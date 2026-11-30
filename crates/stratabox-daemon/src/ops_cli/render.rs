//! Color-free terminal table & dashboard renderers for `fleet`, `layer ls`, and `ps`.

use serde::{Deserialize, Serialize};
use stratabox_proto::models::{
    BackendKind, EdgeHeartbeatSnapshot, FleetSnapshot, LayerInfo, LayerKind, OciRuntimeConfig,
    SandboxInfo, SandboxState,
};

/// Wire-compatible layer listing item supporting both core [`LayerInfo`] and optional extended
/// metadata (`format`, `created_at_ms`) if returned by a newer server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerListItem {
    pub layer_id: String,
    pub kind: LayerKind,
    pub size_bytes: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub edge_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_config: Option<OciRuntimeConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_ms: Option<u64>,
}

impl From<LayerInfo> for LayerListItem {
    fn from(info: LayerInfo) -> Self {
        Self {
            layer_id: info.layer_id,
            kind: info.kind,
            size_bytes: info.size_bytes,
            sha256: info.sha256,
            edge_ids: info.edge_ids,
            oci_config: info.oci_config,
            format: None,
            created_at_ms: None,
        }
    }
}

/// Wire-compatible fleet edge view wrapping [`EdgeHeartbeatSnapshot`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetEdgeView {
    #[serde(flatten)]
    pub snapshot: EdgeHeartbeatSnapshot,
}

/// Wire-compatible fleet dashboard payload matching [`FleetSnapshot`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FleetDashboardPayload {
    pub version: u64,
    pub timestamp_ms: u64,
    #[serde(default)]
    pub edges: Vec<FleetEdgeView>,
    #[serde(default)]
    pub on_prem_utilization: f64,
    #[serde(default)]
    pub total_paused_sandboxes: u32,
    #[serde(default)]
    pub total_auto_pause_count: u64,
    #[serde(default)]
    pub total_auto_resume_count: u64,
    #[serde(default)]
    pub total_reclaimed_bytes: u64,
    #[serde(default)]
    pub total_paused_gib_hours_saved: f64,
    #[serde(default)]
    pub total_fncall_warm_hits: u64,
    #[serde(default)]
    pub total_fncall_invocations: u64,
}

impl From<FleetSnapshot> for FleetDashboardPayload {
    fn from(snap: FleetSnapshot) -> Self {
        Self {
            version: snap.version,
            timestamp_ms: snap.timestamp_ms,
            edges: snap
                .edges
                .into_iter()
                .map(|e| FleetEdgeView { snapshot: e })
                .collect(),
            on_prem_utilization: snap.on_prem_utilization,
            total_paused_sandboxes: snap.total_paused_sandboxes,
            total_auto_pause_count: snap.total_auto_pause_count,
            total_auto_resume_count: snap.total_auto_resume_count,
            total_reclaimed_bytes: snap.total_reclaimed_bytes,
            total_paused_gib_hours_saved: snap.total_paused_gib_hours_saved,
            total_fncall_warm_hits: snap.total_fncall_warm_hits,
            total_fncall_invocations: snap.total_fncall_invocations,
        }
    }
}

/// Format a human-readable byte size (`B`, `KiB`, `MiB`, `GiB`).
pub fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_layer_kind(kind: LayerKind) -> &'static str {
    match kind {
        LayerKind::Base => "base",
        LayerKind::Workspace => "workspace",
        LayerKind::Toolkit => "toolkit",
    }
}

fn format_sandbox_state(state: SandboxState) -> &'static str {
    match state {
        SandboxState::Creating => "CREATING",
        SandboxState::Running => "RUNNING",
        SandboxState::Paused => "PAUSED",
        SandboxState::Stopping => "STOPPING",
        SandboxState::Stopped => "STOPPED",
        SandboxState::Failed => "FAILED",
    }
}

fn format_age(now_ms: u64, created_at_ms: u64) -> String {
    let elapsed_secs = now_ms.saturating_sub(created_at_ms) / 1000;
    if elapsed_secs < 60 {
        format!("{elapsed_secs}s")
    } else if elapsed_secs < 3600 {
        format!("{}m{}s", elapsed_secs / 60, elapsed_secs % 60)
    } else if elapsed_secs < 86_400 {
        format!("{}h{}m", elapsed_secs / 3600, (elapsed_secs % 3600) / 60)
    } else {
        format!(
            "{}d{}h",
            elapsed_secs / 86_400,
            (elapsed_secs % 86_400) / 3600
        )
    }
}

/// Render an aligned table of layers (`LAYER_ID`, `KIND`, `SIZE`, `FORMAT`, `CREATED`, `EDGES`).
pub fn render_layers_table(layers: &[LayerListItem], now_ms: u64) -> String {
    let headers = ["LAYER_ID", "KIND", "SIZE", "FORMAT", "CREATED", "EDGES"];
    let rows: Vec<[String; 6]> = layers
        .iter()
        .map(|l| {
            let fmt = l.format.clone().unwrap_or_else(|| {
                if l.oci_config.is_some() {
                    "erofs+oci".to_string()
                } else {
                    "erofs".to_string()
                }
            });
            let created = l
                .created_at_ms
                .filter(|&ts| ts > 0)
                .map(|ts| format!("{} ago", format_age(now_ms, ts)))
                .unwrap_or_else(|| "-".to_string());
            let edges = if l.edge_ids.is_empty() {
                "-".to_string()
            } else {
                l.edge_ids.join(",")
            };
            [
                l.layer_id.clone(),
                format_layer_kind(l.kind).to_string(),
                format_bytes_human(l.size_bytes),
                fmt,
                created,
                edges,
            ]
        })
        .collect();

    let mut widths: [usize; 6] = headers.map(str::len);
    for row in &rows {
        for (i, col) in row.iter().enumerate() {
            widths[i] = widths[i].max(col.len());
        }
    }

    let mut out = String::new();
    out.push_str(&format!(
        "{:<w0$}  {:<w1$}  {:>w2$}  {:<w3$}  {:<w4$}  {}\n",
        headers[0],
        headers[1],
        headers[2],
        headers[3],
        headers[4],
        headers[5],
        w0 = widths[0],
        w1 = widths[1],
        w2 = widths[2],
        w3 = widths[3],
        w4 = widths[4],
    ));
    for row in &rows {
        out.push_str(&format!(
            "{:<w0$}  {:<w1$}  {:>w2$}  {:<w3$}  {:<w4$}  {}\n",
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            row[5],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
            w4 = widths[4],
        ));
    }
    out
}

/// Render a crisp, color-free terminal fleet dashboard showing every Edge node's health,
/// memory watermark, running/paused/max sandboxes, auto-pause reclamation, FnCall metrics,
/// hardware tags, and supported backends.
pub fn render_fleet_dashboard(fleet: &FleetDashboardPayload) -> String {
    let total_edges = fleet.edges.len();
    let healthy_edges = fleet.edges.iter().filter(|e| e.snapshot.healthy).count();
    let total_active: u32 = fleet
        .edges
        .iter()
        .map(|e| e.snapshot.active_sandboxes)
        .sum();
    let total_paused: u32 = fleet
        .edges
        .iter()
        .map(|e| e.snapshot.paused_sandboxes)
        .sum::<u32>()
        .max(fleet.total_paused_sandboxes);
    let total_running = total_active.saturating_sub(total_paused);
    let total_max: u32 = fleet.edges.iter().map(|e| e.snapshot.max_sandboxes).sum();
    let mem_used_mb: u64 = fleet.edges.iter().map(|e| e.snapshot.memory_used_mb).sum();
    let mem_total_mb: u64 = fleet.edges.iter().map(|e| e.snapshot.memory_total_mb).sum();
    let mem_pct = if mem_total_mb > 0 {
        (mem_used_mb as f64 / mem_total_mb as f64) * 100.0
    } else {
        0.0
    };
    let reclaimed_mb = fleet.total_reclaimed_bytes as f64 / (1024.0 * 1024.0);
    let total_fn_pool: u64 = fleet
        .edges
        .iter()
        .map(|e| e.snapshot.fncall_warm_pool)
        .sum();
    let total_fn_hits: u64 = fleet
        .edges
        .iter()
        .map(|e| e.snapshot.fncall_warm_hits)
        .sum::<u64>()
        .max(fleet.total_fncall_warm_hits);
    let total_fn_invocations: u64 = fleet
        .edges
        .iter()
        .map(|e| e.snapshot.fncall_invocations)
        .sum::<u64>()
        .max(fleet.total_fncall_invocations);

    let mut out = String::new();
    out.push_str(&format!(
        "StrataBox Fleet (v{} | {}/{} edges healthy | on-prem util {:.1}%)\n",
        fleet.version,
        healthy_edges,
        total_edges,
        fleet.on_prem_utilization * 100.0,
    ));
    let fncall_summary = if total_fn_pool > 0 || total_fn_invocations > 0 {
        format!(" | FnCall: {total_fn_hits}/{total_fn_invocations} warm hits")
    } else {
        String::new()
    };
    out.push_str(&format!(
        "Sandboxes: {} running / {} paused / {} max | Memory: {}/{} MB ({:.1}%) | Auto-Pause Reclaimed: {:.1} MB ({} pauses, {} resumes, {:.3} GiB-h){}\n\n",
        total_running,
        total_paused,
        total_max,
        mem_used_mb,
        mem_total_mb,
        mem_pct,
        reclaimed_mb,
        fleet.total_auto_pause_count,
        fleet.total_auto_resume_count,
        fleet.total_paused_gib_hours_saved,
        fncall_summary,
    ));

    if fleet.edges.is_empty() {
        out.push_str("(no edge nodes registered)\n");
        return out;
    }

    let headers = [
        "EDGE_ID",
        "HEALTH",
        "ENDPOINT",
        "MEMORY(MB)",
        "SBX(R/P/M)",
        "RECLAIMED_MB",
        "FNCALL",
        "BACKENDS",
        "TAGS",
    ];

    let rows: Vec<[String; 9]> = fleet
        .edges
        .iter()
        .map(|view| {
            let e = &view.snapshot;
            let health = if e.healthy { "HEALTHY" } else { "UNHEALTHY" };
            let edge_mem_pct = if e.memory_total_mb > 0 {
                (e.memory_used_mb as f64 / e.memory_total_mb as f64) * 100.0
            } else {
                0.0
            };
            let mem_col = format!(
                "{}/{} ({:.1}%)",
                e.memory_used_mb, e.memory_total_mb, edge_mem_pct
            );
            let running = e.active_sandboxes.saturating_sub(e.paused_sandboxes);
            let sbx_col = format!("{}/{}/{}", running, e.paused_sandboxes, e.max_sandboxes);
            let edge_reclaimed_mb = e.reclaimed_bytes_total as f64 / (1024.0 * 1024.0);
            let reclaim_col = format!(
                "{:.1} ({}p/{}r)",
                edge_reclaimed_mb, e.auto_pause_count, e.auto_resume_count
            );

            let fn_active: u32 = e
                .counts_by_group
                .iter()
                .filter(|g| g.backend == BackendKind::FnCall)
                .map(|g| g.count)
                .sum();
            let fncall_col = if e.fncall_warm_pool > 0 {
                format!(
                    "pool={} hits={}/{}",
                    e.fncall_warm_pool, e.fncall_warm_hits, e.fncall_invocations
                )
            } else if e.fncall_invocations > 0 || e.fncall_warm_hits > 0 {
                format!("hits={}/{}", e.fncall_warm_hits, e.fncall_invocations)
            } else if e.supported_backends.contains(&BackendKind::FnCall) {
                format!("warm(active={fn_active})")
            } else {
                "-".to_string()
            };

            let backends_col = if e.supported_backends.is_empty() {
                "-".to_string()
            } else {
                e.supported_backends
                    .iter()
                    .map(|b| b.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            };

            let mut tags = e.hardware_tags.clone();
            if e.is_cloud && !tags.iter().any(|t| t == "cloud") {
                tags.push("cloud".to_string());
            }
            let tags_col = if tags.is_empty() {
                "-".to_string()
            } else {
                tags.join(",")
            };

            [
                e.edge_id.clone(),
                health.to_string(),
                e.endpoint.clone(),
                mem_col,
                sbx_col,
                reclaim_col,
                fncall_col,
                backends_col,
                tags_col,
            ]
        })
        .collect();

    let mut widths: [usize; 9] = headers.map(str::len);
    for row in &rows {
        for (i, col) in row.iter().enumerate() {
            widths[i] = widths[i].max(col.len());
        }
    }

    out.push_str(&format!(
        "{:<w0$}  {:<w1$}  {:<w2$}  {:>w3$}  {:>w4$}  {:>w5$}  {:<w6$}  {:<w7$}  {}\n",
        headers[0],
        headers[1],
        headers[2],
        headers[3],
        headers[4],
        headers[5],
        headers[6],
        headers[7],
        headers[8],
        w0 = widths[0],
        w1 = widths[1],
        w2 = widths[2],
        w3 = widths[3],
        w4 = widths[4],
        w5 = widths[5],
        w6 = widths[6],
        w7 = widths[7],
    ));
    for row in &rows {
        out.push_str(&format!(
            "{:<w0$}  {:<w1$}  {:<w2$}  {:>w3$}  {:>w4$}  {:>w5$}  {:<w6$}  {:<w7$}  {}\n",
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            row[5],
            row[6],
            row[7],
            row[8],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
            w4 = widths[4],
            w5 = widths[5],
            w6 = widths[6],
            w7 = widths[7],
        ));
    }
    out
}

pub(crate) fn print_sandboxes_table(sandboxes: &[SandboxInfo], now_ms: u64) {
    let headers = [
        "SANDBOX_ID",
        "BACKEND",
        "STATE",
        "EDGE",
        "PROJECT",
        "MEM_MB",
        "AGE",
    ];
    let rows: Vec<[String; 7]> = sandboxes
        .iter()
        .map(|s| {
            [
                s.sandbox_id.to_string(),
                s.backend.as_str().to_string(),
                format_sandbox_state(s.state).to_string(),
                s.edge_id.clone(),
                s.project_id.clone(),
                s.memory_limit_mb.to_string(),
                format_age(now_ms, s.created_at_ms),
            ]
        })
        .collect();

    let mut widths: [usize; 7] = headers.map(str::len);
    for row in &rows {
        for (i, col) in row.iter().enumerate() {
            widths[i] = widths[i].max(col.len());
        }
    }

    println!(
        "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {:>w5$}  {}",
        headers[0],
        headers[1],
        headers[2],
        headers[3],
        headers[4],
        headers[5],
        headers[6],
        w0 = widths[0],
        w1 = widths[1],
        w2 = widths[2],
        w3 = widths[3],
        w4 = widths[4],
        w5 = widths[5],
    );
    for row in &rows {
        println!(
            "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {:>w5$}  {}",
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            row[5],
            row[6],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
            w4 = widths[4],
            w5 = widths[5],
        );
    }
}
