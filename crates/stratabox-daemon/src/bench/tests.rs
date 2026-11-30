use super::*;
use crate::ops_cli::{parse_cli_from, Commands};

#[test]
fn bench_config_default_never_mutates_tracked_repo_docs_while_cli_keeps_default_output() {
    let cfg = BenchConfig::default();
    assert_ne!(
        cfg.report_markdown_path,
        Path::new("docs/benchmark_report.md"),
        "programmatic BenchConfig::default() must use an ephemeral path so tests never dirty docs/benchmark_report.md"
    );
    assert!(
        cfg.report_markdown_path.is_absolute(),
        "expected absolute temp report path, got {}",
        cfg.report_markdown_path.display()
    );
    assert!(cfg.json_out_path.is_none());

    let cli = parse_cli_from("stratabox-daemon", ["stratabox-daemon", "bench"]).unwrap();
    match cli.command {
        Commands::Bench { output, .. } => {
            assert_eq!(output, Path::new("docs/benchmark_report.md"));
        }
        other => panic!("expected Commands::Bench, got {other:?}"),
    }
}

#[test]
fn parse_cpuinfo_supports_gb200_grace_graviton4_apple_silicon_and_x86_64() {
    let grace_cpuinfo = "\
processor\t: 0
BogoMIPS\t: 2000.00
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics sve sve2
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd4f
CPU revision\t: 0

processor\t: 1
CPU implementer\t: 0x41
CPU part\t: 0xd4f
Model\t\t: NVIDIA Grace CPU
";
    let (grace_model, grace_cpus) =
        parse_cpuinfo_summary_for_arch(grace_cpuinfo, HostArch::Aarch64);
    assert_eq!(grace_cpus, 2);
    assert!(
        grace_model.contains("NVIDIA Grace CPU") && grace_model.contains("Neoverse-V2"),
        "got {grace_model}"
    );

    let graviton4_cpuinfo = "\
processor\t: 0
CPU implementer\t: 0x41
CPU part\t: 0xd4f
";
    let (g4_model, g4_cpus) = parse_cpuinfo_summary_for_arch(graviton4_cpuinfo, HostArch::Aarch64);
    assert_eq!(g4_cpus, 1);
    assert_eq!(g4_model, "ARM Neoverse-V2 (0xd4f)");

    let apple_vm_cpuinfo = "\
processor\t: 0
CPU implementer\t: 0x61
CPU part\t: 0x033
Model\t\t: Apple Virtualization Generic Platform
";
    let (apple_model, _) = parse_cpuinfo_summary_for_arch(apple_vm_cpuinfo, HostArch::Aarch64);
    assert!(
        apple_model.contains("Apple Virtualization") && apple_model.contains("Apple Silicon"),
        "got {apple_model}"
    );

    let x86_cpuinfo = "processor\t: 0\nmodel name\t: AMD EPYC 9654 96-Core Processor\n";
    let (x86_model, x86_cpus) = parse_cpuinfo_summary_for_arch(x86_cpuinfo, HostArch::X86_64);
    assert_eq!(x86_cpus, 1);
    assert_eq!(x86_model, "AMD EPYC 9654 96-Core Processor");
}
