//! [`ServiceEndpointRegistry`] and bounded/cached DNS resolution for domain-backed service rules.

use super::allowlist::{parse_ip_cidr_parts, ParsedCidr};
use super::{
    cidr_is_subset_of, cidr_v6_is_subset_of, cidrs_overlap, cidrs_v6_overlap, is_imds_cidr,
    is_imds_cidr_v6, DomainEndpointSpec, EndpointRule, ALLOW_PRIVATE_EGRESS_CIDRS_ENV,
    AWS_IMDS_IPV6, DNS_LOOKUP_TIMEOUT,
};
use parking_lot::RwLock;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use stratabox_proto::error::{ApiError, ApiResult};

#[derive(Debug, Clone, Default)]
struct ServiceDefinition {
    baseline_rules: Vec<EndpointRule>,
    domains: Vec<DomainEndpointSpec>,
}

#[derive(Debug, Clone)]
struct CachedDnsEntry {
    resolved_at: Instant,
    addrs: Vec<Ipv4Addr>,
}

const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DNS_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_GLOBAL_DNS_CACHE_ENTRIES: usize = 512;
const MAX_CONCURRENT_DNS_LOOKUPS: usize = 16;

static ACTIVE_DNS_THREADS: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_DNS_CACHE: OnceLock<RwLock<BTreeMap<(String, u16), CachedDnsEntry>>> =
    OnceLock::new();

/// Configurable registry mapping logical service names to baseline CIDR [`EndpointRule`]s and
/// dynamically DNS-resolved [`DomainEndpointSpec`]s.
#[derive(Debug, Clone)]
pub struct ServiceEndpointRegistry {
    inner: Arc<RwLock<BTreeMap<String, ServiceDefinition>>>,
    dns_cache: Arc<RwLock<BTreeMap<(String, u16), CachedDnsEntry>>>,
    allowed_private_cidrs: Arc<RwLock<BTreeSet<(Ipv4Addr, u8)>>>,
    allowed_private_cidrs_v6: Arc<RwLock<BTreeSet<(Ipv6Addr, u8)>>>,
}

impl Default for ServiceEndpointRegistry {
    fn default() -> Self {
        let reg = Self::empty();
        if let Ok(raw) = std::env::var(ALLOW_PRIVATE_EGRESS_CIDRS_ENV) {
            for tok in raw.split(',') {
                let trimmed = tok.trim();
                if !trimmed.is_empty() {
                    if trimmed.matches(':').count() == 1 && !trimmed.contains("::") {
                        for sub in trimmed.split(':') {
                            let st = sub.trim();
                            if !st.is_empty() {
                                if let Err(e) = reg.allow_private_cidr(st) {
                                    tracing::warn!(
                                        cidr = %st,
                                        error = %e,
                                        "ignoring invalid entry in {ALLOW_PRIVATE_EGRESS_CIDRS_ENV}"
                                    );
                                }
                            }
                        }
                    } else if let Err(e) = reg.allow_private_cidr(trimmed) {
                        tracing::warn!(
                            cidr = %trimmed,
                            error = %e,
                            "ignoring invalid entry in {ALLOW_PRIVATE_EGRESS_CIDRS_ENV}"
                        );
                    }
                }
            }
        }
        reg.register_service_with_domains(
            "pypi",
            vec![
                EndpointRule::tcp("151.101.0.0/16", 443),
                EndpointRule::tcp("202.141.160.110/32", 443),
            ],
            vec![
                DomainEndpointSpec::tcp("pypi.org", 443),
                DomainEndpointSpec::tcp("files.pythonhosted.org", 443),
                DomainEndpointSpec::tcp("mirrors.ustc.edu.cn", 443),
            ],
        );
        reg.register_service_with_domains(
            "npm",
            vec![
                EndpointRule::tcp("104.16.0.0/12", 443),
                EndpointRule::tcp("172.64.0.0/13", 443),
            ],
            vec![
                DomainEndpointSpec::tcp("registry.npmjs.org", 443),
                DomainEndpointSpec::tcp("npmjs.org", 443),
            ],
        );
        reg.register_service_with_domains(
            "crates",
            vec![
                EndpointRule::tcp("180.76.0.0/16", 443),
                EndpointRule::tcp("13.224.0.0/14", 443),
            ],
            vec![
                DomainEndpointSpec::tcp("index.crates.io", 443),
                DomainEndpointSpec::tcp("static.crates.io", 443),
                DomainEndpointSpec::tcp("crates.io", 443),
                DomainEndpointSpec::tcp("rsproxy.cn", 443),
            ],
        );
        reg.register_service_with_domains(
            "goproxy",
            vec![
                EndpointRule::tcp("180.163.0.0/16", 443),
                EndpointRule::tcp("142.250.0.0/15", 443),
            ],
            vec![
                DomainEndpointSpec::tcp("goproxy.cn", 443),
                DomainEndpointSpec::tcp("proxy.golang.org", 443),
                DomainEndpointSpec::tcp("sum.golang.org", 443),
            ],
        );
        reg.register_service_with_domains(
            "github",
            vec![EndpointRule::tcp("140.82.112.0/20", 443)],
            vec![
                DomainEndpointSpec::tcp("github.com", 443),
                DomainEndpointSpec::tcp("api.github.com", 443),
                DomainEndpointSpec::tcp("codeload.github.com", 443),
                DomainEndpointSpec::tcp("objects.githubusercontent.com", 443),
            ],
        );
        reg
    }
}

impl ServiceEndpointRegistry {
    pub fn empty() -> Self {
        Self {
            inner: Arc::new(RwLock::new(BTreeMap::new())),
            dns_cache: Arc::new(RwLock::new(BTreeMap::new())),
            allowed_private_cidrs: Arc::new(RwLock::new(BTreeSet::new())),
            allowed_private_cidrs_v6: Arc::new(RwLock::new(BTreeSet::new())),
        }
    }

    pub fn allow_private_cidr(&self, cidr: &str) -> ApiResult<()> {
        match parse_ip_cidr_parts(cidr.trim())? {
            ParsedCidr::V4(net_ip, prefix) => {
                if prefix < 8 {
                    return Err(ApiError::invalid_argument(format!(
                        "refusing overly broad host private egress override '{cidr}' (prefix must be >= 8)"
                    )));
                }
                if cidrs_overlap(net_ip, prefix, Ipv4Addr::new(169, 254, 0, 0), 16) {
                    return Err(ApiError::invalid_argument(format!(
                        "cloud IMDS / link-local range 169.254.0.0/16 cannot be exempted ('{cidr}')"
                    )));
                }
                self.allowed_private_cidrs.write().insert((net_ip, prefix));
                Ok(())
            }
            ParsedCidr::V6(net_ip, prefix) => {
                if prefix < 16 {
                    return Err(ApiError::invalid_argument(format!(
                        "refusing overly broad host IPv6 private egress override '{cidr}' (prefix must be >= 16)"
                    )));
                }
                if cidrs_v6_overlap(
                    net_ip,
                    prefix,
                    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
                    10,
                ) || cidrs_v6_overlap(net_ip, prefix, AWS_IMDS_IPV6, 128)
                {
                    return Err(ApiError::invalid_argument(format!(
                        "cloud IPv6 IMDS / link-local range cannot be exempted ('{cidr}')"
                    )));
                }
                self.allowed_private_cidrs_v6
                    .write()
                    .insert((net_ip, prefix));
                Ok(())
            }
        }
    }

    pub fn clear_allowed_private_cidrs(&self) {
        self.allowed_private_cidrs.write().clear();
        self.allowed_private_cidrs_v6.write().clear();
    }

    pub fn is_private_cidr_allowed(&self, net_ip: Ipv4Addr, prefix: u8) -> bool {
        if is_imds_cidr(net_ip, prefix)
            || cidrs_overlap(net_ip, prefix, Ipv4Addr::new(169, 254, 0, 0), 16)
        {
            return false;
        }
        self.allowed_private_cidrs
            .read()
            .iter()
            .any(|&(allow_net, allow_pfx)| cidr_is_subset_of(net_ip, prefix, allow_net, allow_pfx))
    }

    pub fn is_private_cidr_v6_allowed(&self, net_ip: Ipv6Addr, prefix: u8) -> bool {
        if is_imds_cidr_v6(net_ip, prefix)
            || cidrs_v6_overlap(
                net_ip,
                prefix,
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
                10,
            )
            || cidrs_v6_overlap(net_ip, prefix, AWS_IMDS_IPV6, 128)
        {
            return false;
        }
        self.allowed_private_cidrs_v6
            .read()
            .iter()
            .any(|&(allow_net, allow_pfx)| {
                cidr_v6_is_subset_of(net_ip, prefix, allow_net, allow_pfx)
            })
    }

    pub fn register_service(&self, service_name: impl AsRef<str>, rules: Vec<EndpointRule>) {
        self.inner.write().insert(
            service_name.as_ref().trim().to_ascii_lowercase(),
            ServiceDefinition {
                baseline_rules: rules,
                domains: Vec::new(),
            },
        );
    }

    pub fn register_service_with_domains(
        &self,
        service_name: impl AsRef<str>,
        baseline_rules: Vec<EndpointRule>,
        domains: Vec<DomainEndpointSpec>,
    ) {
        self.inner.write().insert(
            service_name.as_ref().trim().to_ascii_lowercase(),
            ServiceDefinition {
                baseline_rules,
                domains,
            },
        );
    }

    pub fn add_service_domain(&self, service_name: impl AsRef<str>, spec: DomainEndpointSpec) {
        let key = service_name.as_ref().trim().to_ascii_lowercase();
        let mut guard = self.inner.write();
        let entry = guard.entry(key).or_default();
        if !entry.domains.contains(&spec) {
            entry.domains.push(spec);
        }
    }

    pub fn service_domains(&self, service_name: &str) -> Vec<DomainEndpointSpec> {
        self.inner
            .read()
            .get(&service_name.trim().to_ascii_lowercase())
            .map(|d| d.domains.clone())
            .unwrap_or_default()
    }

    pub fn remove_service(&self, service_name: &str) {
        self.inner
            .write()
            .remove(&service_name.trim().to_ascii_lowercase());
    }

    pub fn resolve_domain_ipv4(&self, domain: &str, port: u16) -> Vec<Ipv4Addr> {
        let norm_domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm_domain.is_empty() {
            return Vec::new();
        }
        let cache_key = (norm_domain.clone(), port);

        if let Some(hit) = self.dns_cache.read().get(&cache_key) {
            let ttl = if hit.addrs.is_empty() {
                DNS_NEGATIVE_CACHE_TTL
            } else {
                DNS_CACHE_TTL
            };
            if hit.resolved_at.elapsed() < ttl {
                return hit.addrs.clone();
            }
        }

        let resolved = resolve_hostname_ipv4_bounded(&norm_domain, port, DNS_LOOKUP_TIMEOUT);
        if !resolved.is_empty() {
            self.dns_cache.write().insert(
                cache_key,
                CachedDnsEntry {
                    resolved_at: Instant::now(),
                    addrs: resolved.clone(),
                },
            );
            return resolved;
        }

        if let Some(stale) = self
            .dns_cache
            .read()
            .get(&cache_key)
            .filter(|e| !e.addrs.is_empty())
            .map(|e| e.addrs.clone())
        {
            return stale;
        }
        self.dns_cache.write().insert(
            cache_key,
            CachedDnsEntry {
                resolved_at: Instant::now(),
                addrs: Vec::new(),
            },
        );
        Vec::new()
    }

    pub fn get_service(&self, service_name: &str) -> Option<Vec<EndpointRule>> {
        let (baseline, dynamic) = self.get_service_parts(service_name)?;
        let mut merged = BTreeSet::new();
        for rule in baseline {
            merged.insert(rule);
        }
        for rule in dynamic {
            merged.insert(rule);
        }
        Some(merged.into_iter().collect())
    }

    pub(crate) fn get_service_parts(
        &self,
        service_name: &str,
    ) -> Option<(Vec<EndpointRule>, Vec<EndpointRule>)> {
        let def = self
            .inner
            .read()
            .get(&service_name.trim().to_ascii_lowercase())
            .cloned()?;

        let mut dynamic = BTreeSet::new();
        for dom in def.domains {
            for ipv4 in self.resolve_domain_ipv4(&dom.domain, dom.port) {
                dynamic.insert(EndpointRule {
                    cidr: format!("{ipv4}/32"),
                    port: Some(dom.port),
                    proto: dom.proto,
                });
            }
        }
        Some((def.baseline_rules, dynamic.into_iter().collect()))
    }
}

struct DnsThreadPermitGuard;

impl Drop for DnsThreadPermitGuard {
    fn drop(&mut self) {
        ACTIVE_DNS_THREADS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_dns_thread_permit() -> Option<DnsThreadPermitGuard> {
    let mut cur = ACTIVE_DNS_THREADS.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_DNS_LOOKUPS {
            return None;
        }
        match ACTIVE_DNS_THREADS.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(DnsThreadPermitGuard),
            Err(actual) => cur = actual,
        }
    }
}

pub(in crate::network::policy) fn resolve_hostname_ipv4_bounded(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Vec<Ipv4Addr> {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return Vec::new();
    }
    if norm == "localhost" {
        return vec![Ipv4Addr::LOCALHOST];
    }

    let global_cache = GLOBAL_DNS_CACHE.get_or_init(|| RwLock::new(BTreeMap::new()));
    let key = (norm.clone(), port);
    if let Some(hit) = global_cache.read().get(&key) {
        let ttl = if hit.addrs.is_empty() {
            DNS_NEGATIVE_CACHE_TTL
        } else {
            DNS_CACHE_TTL
        };
        if hit.resolved_at.elapsed() < ttl {
            return hit.addrs.clone();
        }
    }

    let Some(permit) = try_acquire_dns_thread_permit() else {
        tracing::warn!(
            host = %norm,
            "skipping DNS lookup: concurrent resolver thread cap ({MAX_CONCURRENT_DNS_LOOKUPS}) reached"
        );
        return Vec::new();
    };

    let host_owned = norm;
    let (tx, rx) = mpsc::channel();
    let spawned = thread::Builder::new()
        .name("stratabox-dns".to_string())
        .spawn(move || {
            let _permit = permit;
            let res = (host_owned.as_str(), port).to_socket_addrs().map(|iter| {
                let mut v4s = BTreeSet::new();
                for sa in iter {
                    if let IpAddr::V4(v4) = sa.ip() {
                        v4s.insert(v4);
                    }
                }
                v4s.into_iter().collect::<Vec<_>>()
            });
            let _ = tx.send(res);
        });
    if spawned.is_err() {
        return Vec::new();
    }

    let out = match rx.recv_timeout(timeout) {
        Ok(Ok(list)) => list,
        _ => Vec::new(),
    };

    {
        let mut guard = global_cache.write();
        if guard.len() >= MAX_GLOBAL_DNS_CACHE_ENTRIES && !guard.contains_key(&key) {
            guard.clear();
        }
        guard.insert(
            key,
            CachedDnsEntry {
                resolved_at: Instant::now(),
                addrs: out.clone(),
            },
        );
    }

    out
}
