//! CLI and programmatic helpers for `stratabox-daemon layer` (`build`, `import`, `import-oci`,
//! `publish-dir`, `compact`, `bootstrap-base`, `ls`, `rm`).

mod manifest;
mod oci_import;
mod oci_layout;
mod publish_dir;

pub use manifest::{
    load_persisted_oci_manifests, register_oci_import_manifest, register_oci_import_manifest_file,
    ImportedOciLayer, OciCompactedLayerEntry, OciImportManifest, OciImportOptions,
};
pub use oci_import::{import_oci_image, import_oci_into_provider};
pub use publish_dir::{publish_layer_dir, PublishLayerDirOptions, PublishedLayerDirSummary};
pub use stratabox_proto::models::OciRuntimeConfig;

use crate::bootstrap::{
    cleanup_process_bootstrap_cache, ensure_default_base_erofs, locate_agent_binary,
};
use crate::storage_sync::Shared3fsStorageProvider;
use anyhow::{bail, Context, Result};
use clap::{Subcommand, ValueEnum};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use stratabox_proto::constants::{COMPACTION_THRESHOLD_BYTES, ON_DEMAND_CHUNK_BYTES};
use stratabox_proto::models::LayerKind;
use stratabox_storage::{
    compact_layers, CompactionInputLayer, ErofsArtifact, ErofsBuildOptions, ErofsBuilder,
    LayerRecord, LinuxStorageProvider,
};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LayerKindArg {
    /// Immutable OS/runtime rootfs base layer
    Base,
    /// Composable read-only code/repository workspace layer
    Workspace,
    /// Composable read-only evaluation harness or toolchain layer
    Toolkit,
}

impl From<LayerKindArg> for LayerKind {
    fn from(v: LayerKindArg) -> Self {
        match v {
            LayerKindArg::Base => Self::Base,
            LayerKindArg::Workspace => Self::Workspace,
            LayerKindArg::Toolkit => Self::Toolkit,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum LayerCommand {
    /// Compile a local directory tree into an immutable 256 KiB-chunked EROFS image (`mkfs.erofs`).
    Build {
        /// Source directory to package.
        #[arg(long)]
        source: PathBuf,
        /// Output `.erofs` image path.
        #[arg(long)]
        output: PathBuf,
        /// Optional multi-device `--blobdev` output path.
        #[arg(long)]
        blobdev: Option<PathBuf>,
        /// EROFS chunk size in bytes (default `262144` = 256 KiB).
        #[arg(long, default_value_t = ON_DEMAND_CHUNK_BYTES)]
        chunk_size: usize,
    },

    /// Import a directory or `.tar` / `.tar.gz` / `.tar.zst` archive into a storage root (and optional shared 3FS dir).
    Import {
        /// Node storage root directory.
        #[arg(long)]
        storage_root: PathBuf,
        /// Optional shared 3FS directory so all cluster edges discover the imported layer.
        #[arg(long)]
        shared_3fs_dir: Option<PathBuf>,
        /// Canonical layer identifier (e.g. `ws/swe-django:v1` or `tk/harness:v4.1`).
        #[arg(long)]
        layer_id: String,
        /// Layer classification (`base`, `workspace`, `toolkit`).
        #[arg(long, value_enum, default_value_t = LayerKindArg::Workspace)]
        kind: LayerKindArg,
        /// Source directory or tarball path.
        #[arg(long)]
        source: PathBuf,
    },

    /// Convert a `docker save` tarball, OCI Image Layout directory, or `docker:<image_ref>` into
    /// offline-compacted (`<= 3 GiB`) EROFS base layers (single-file or multi-device `--blobdev`).
    ImportOci {
        /// OCI Image Layout dir, `docker save` tarball (`.tar`/`.tar.gz`/`.tar.zst`), or `docker:<image_ref>`.
        #[arg(long)]
        source: String,
        /// Output directory on `ext4` where `.erofs` (or `meta.erofs` + `data.blob`) and manifest JSON are written.
        #[arg(long)]
        output_dir: PathBuf,
        /// Canonical StrataBox base layer identifier (e.g. `base/alpine:3.20` or `oci/python:3.12`).
        #[arg(long)]
        layer_id: String,
        /// Optional tag/reference selector when the OCI layout or archive holds multiple images.
        #[arg(long)]
        image_ref: Option<String>,
        /// Emit multi-device EROFS (`meta.erofs` + `--blobdev` `data.blob`) instead of single-file `.erofs`.
        #[arg(long, visible_alias = "blobdev", default_value_t = false)]
        multi_device: bool,
        /// EROFS chunk size in bytes (default `262144` = 256 KiB).
        #[arg(long, default_value_t = ON_DEMAND_CHUNK_BYTES)]
        chunk_size: usize,
        /// Offline consecutive base-layer compaction cap in bytes (default `3221225472` = 3 GiB).
        #[arg(long, default_value_t = COMPACTION_THRESHOLD_BYTES)]
        threshold_bytes: u64,
        /// Optional explicit output path for the generated `OciImportManifest` JSON file.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Optional node storage root to immediately register the imported composite base stack into.
        #[arg(long)]
        storage_root: Option<PathBuf>,
        /// Optional shared 3FS directory to publish compacted EROFS artifacts into.
        #[arg(long)]
        shared_3fs_dir: Option<PathBuf>,
        /// When `--source docker:<image_ref>` is missing locally, run `docker pull` before `docker save`.
        #[arg(long, default_value_t = false)]
        pull_if_missing: bool,
    },

    /// Compile a directory, tar archive, or OCI/`docker:` image into multi-device 256 KiB EROFS
    /// with a single contiguous `data.blob` per layer for HTTP Range object or dataset hosting.
    PublishDir {
        /// Local directory, `.tar`/`.tar.gz`/`.tar.tgz`/`.tar.zst` archive, OCI layout dir, `docker save` tarball, or `docker:<image_ref>`.
        #[arg(long)]
        source: String,
        /// Canonical layer identifier (e.g. `swebench/base:ubuntu22`, `swebench/tk:django-py39`, `swebench/ws:django__django-11099`).
        #[arg(long)]
        layer_id: String,
        /// Layer classification (`base`, `toolkit`, `workspace`).
        #[arg(long, value_enum, default_value_t = LayerKindArg::Workspace)]
        kind: LayerKindArg,
        /// Destination export directory receiving `blobs/<blob_slug>/` and `layers/<slug>/`.
        #[arg(long)]
        out_remote_dir: PathBuf,
        /// EROFS chunk size in bytes (default `262144` = 256 KiB).
        #[arg(long, default_value_t = ON_DEMAND_CHUNK_BYTES)]
        chunk_size: usize,
        /// Optional tag/reference selector when the OCI layout or archive holds multiple images.
        #[arg(long)]
        image_ref: Option<String>,
        /// When `--source docker:<image_ref>` is missing locally, run `docker pull` before `docker save`.
        #[arg(long, default_value_t = false)]
        pull_if_missing: bool,
    },

    /// Offline base-layer compaction (`<= threshold_bytes`, default 3 GiB) preserving `overlayfs` whiteouts.
    Compact {
        /// Output directory where compacted `.erofs` artifacts will be written.
        #[arg(long)]
        output_dir: PathBuf,
        /// Compaction size ceiling in bytes (default `3221225472` = 3 GiB).
        #[arg(long, default_value_t = COMPACTION_THRESHOLD_BYTES)]
        threshold_bytes: u64,
        /// Ordered bottom-to-top input layers formatted as `<layer_id>=<dir_or_tar_or_erofs_path>`.
        #[arg(long = "layer", required = true)]
        layers: Vec<String>,
    },

    /// Build the default `base:default` EROFS rootfs image used by `stratabox-daemon cluster` and `edge`.
    BootstrapBase {
        /// Output `.erofs` image path.
        #[arg(long)]
        output: PathBuf,
        /// Optional explicit `stratabox-agent` binary path (defaults to static `{x86_64,aarch64}-unknown-linux-musl` auto-detection or `STRATABOX_AGENT_BIN`).
        #[arg(long)]
        agent_bin: Option<PathBuf>,
    },

    /// List immutable EROFS layers registered across a running StrataBox cluster (`GET /v1/layers`).
    #[command(visible_alias = "list")]
    Ls {
        /// Control-plane endpoint URL.
        #[arg(
            long,
            env = "STRATABOX_ENDPOINT",
            default_value = "http://127.0.0.1:18080"
        )]
        endpoint: String,
        /// IAM bearer token.
        #[arg(
            long,
            env = "STRATABOX_TOKEN",
            default_value = stratabox_control::DEFAULT_ROOT_TOKEN
        )]
        token: String,
        /// Optional layer kind filter (`base`, `workspace`, `toolkit`).
        #[arg(long, value_enum)]
        kind: Option<LayerKindArg>,
        /// Optional layer ID prefix filter (e.g. `ws/` or `base:`).
        #[arg(long)]
        prefix: Option<String>,
        /// Output raw JSON instead of an aligned table.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Remove immutable EROFS layer(s) across a running StrataBox cluster (`DELETE /v1/layers/<layer_id>`).
    #[command(visible_alias = "delete")]
    Rm {
        /// Ignore `404 Not Found` errors when removing layers.
        #[arg(short = 'f', long, default_value_t = false)]
        force: bool,
        /// Control-plane endpoint URL.
        #[arg(
            long,
            env = "STRATABOX_ENDPOINT",
            default_value = "http://127.0.0.1:18080"
        )]
        endpoint: String,
        /// IAM bearer token.
        #[arg(
            long,
            env = "STRATABOX_TOKEN",
            default_value = stratabox_control::DEFAULT_ROOT_TOKEN
        )]
        token: String,
        /// Output raw JSON responses instead of plain layer IDs.
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Positional layer ID(s) to delete (e.g. `ws/my-repo:v1`).
        #[arg(required = true)]
        layer_ids: Vec<String>,
    },
}

impl LayerCommand {
    /// Returns `true` when this subcommand operates over HTTP against a running Control Plane (`ls`, `rm`).
    pub const fn is_remote(&self) -> bool {
        matches!(self, Self::Ls { .. } | Self::Rm { .. })
    }

    /// Returns `true` when this subcommand may mount filesystems locally (`import`, `import-oci`).
    pub const fn needs_private_mount_ns(&self) -> bool {
        matches!(self, Self::Import { .. } | Self::ImportOci { .. })
    }
}

#[derive(Debug, Serialize)]
pub struct CompactedLayerSummary {
    pub compacted_layer_id: String,
    pub merged_layer_ids: Vec<String>,
    pub input_bytes_sum: u64,
    pub erofs_path: PathBuf,
    pub erofs_size_bytes: u64,
    pub sha256: String,
}

pub fn execute_layer_command(cmd: LayerCommand) -> Result<()> {
    let result = execute_layer_command_inner(cmd);
    cleanup_process_bootstrap_cache();
    result
}

fn execute_layer_command_inner(cmd: LayerCommand) -> Result<()> {
    match cmd {
        LayerCommand::Build {
            source,
            output,
            blobdev,
            chunk_size,
        } => {
            let art = build_erofs_layer(&source, &output, blobdev.as_deref(), chunk_size)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "image_path": art.image_path,
                    "blob_path": art.blob_path,
                    "image_size_bytes": art.image_size_bytes,
                    "blob_size_bytes": art.blob_size_bytes,
                    "sha256": art.sha256,
                }))?
            );
            Ok(())
        }
        LayerCommand::Import {
            storage_root,
            shared_3fs_dir,
            layer_id,
            kind,
            source,
        } => {
            let rec = import_layer_source(
                &storage_root,
                shared_3fs_dir.as_deref(),
                &layer_id,
                kind.into(),
                &source,
            )?;
            println!("{}", serde_json::to_string_pretty(&rec)?);
            Ok(())
        }
        LayerCommand::ImportOci {
            source,
            output_dir,
            layer_id,
            image_ref,
            multi_device,
            chunk_size,
            threshold_bytes,
            manifest_out,
            storage_root,
            shared_3fs_dir,
            pull_if_missing,
        } => {
            let manifest = import_oci_image(&OciImportOptions {
                source,
                output_dir,
                base_layer_id: layer_id,
                kind: LayerKind::Base,
                image_ref,
                multi_device,
                chunk_size_bytes: chunk_size,
                compaction_threshold_bytes: threshold_bytes,
                manifest_out,
                storage_root,
                shared_3fs_dir,
                pull_if_missing,
            })?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
            Ok(())
        }
        LayerCommand::PublishDir {
            source,
            layer_id,
            kind,
            out_remote_dir,
            chunk_size,
            image_ref,
            pull_if_missing,
        } => {
            let summary = publish_layer_dir(&PublishLayerDirOptions {
                source,
                layer_id,
                kind: kind.into(),
                out_remote_dir,
                chunk_size_bytes: chunk_size,
                image_ref,
                pull_if_missing,
            })?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        LayerCommand::Compact {
            output_dir,
            threshold_bytes,
            layers,
        } => {
            let summaries = compact_layer_specs(&output_dir, threshold_bytes, &layers)?;
            println!("{}", serde_json::to_string_pretty(&summaries)?);
            Ok(())
        }
        LayerCommand::BootstrapBase { output, agent_bin } => {
            let agent = locate_agent_binary(agent_bin.as_deref())?;
            let art = ensure_default_base_erofs(&output, &agent)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "layer_id": "base:default",
                    "image_path": art.image_path,
                    "image_size_bytes": art.image_size_bytes,
                    "sha256": art.sha256,
                }))?
            );
            Ok(())
        }
        LayerCommand::Ls { .. } | LayerCommand::Rm { .. } => {
            bail!(
                "remote layer subcommands (`ls`/`rm`) must be invoked through the async CLI runner"
            )
        }
    }
}

/// Programmatic EROFS layer builder (`stratabox-daemon layer build`).
pub fn build_erofs_layer(
    source_dir: &Path,
    output_path: &Path,
    blobdev_path: Option<&Path>,
    chunk_size_bytes: usize,
) -> Result<ErofsArtifact> {
    if !source_dir.is_dir() {
        bail!("source directory '{}' does not exist", source_dir.display());
    }
    let art = ErofsBuilder::build_from_dir(
        source_dir,
        output_path,
        &ErofsBuildOptions {
            chunk_size_bytes,
            strip_overlayfs_meta: false,
            blobdev_path: blobdev_path.map(Path::to_path_buf),
            compressor: None,
            fixed_timestamp: Some(1_700_000_000),
        },
    )
    .map_err(|e| anyhow::anyhow!("EROFS build failed: {e}"))?;

    if let Some(bp) = blobdev_path {
        if !bp.exists() {
            fs::write(bp, [])?;
        }
    }
    Ok(art)
}

/// Programmatic layer importer from directory or tarball (`stratabox-daemon layer import`).
pub fn import_layer_source(
    storage_root: &Path,
    shared_3fs_dir: Option<&Path>,
    layer_id: &str,
    kind: LayerKind,
    source: &Path,
) -> Result<LayerRecord> {
    let local = LinuxStorageProvider::new(storage_root)
        .map_err(|e| anyhow::anyhow!("init LinuxStorageProvider: {e}"))?;
    let sync_provider =
        Shared3fsStorageProvider::new(local, shared_3fs_dir.map(Path::to_path_buf))?;

    let rec = if source.is_dir() {
        sync_provider
            .local()
            .import_directory(layer_id, kind, source)
            .map_err(|e| anyhow::anyhow!("import_directory failed: {e}"))?
    } else if source.is_file() {
        let name = source.to_string_lossy();
        if name.ends_with(".erofs") {
            sync_provider
                .local()
                .register_erofs_image(layer_id, kind, source, None)
                .map_err(|e| anyhow::anyhow!("register_erofs_image failed: {e}"))?
        } else {
            sync_provider
                .local()
                .import_tarball(layer_id, kind, source)
                .map_err(|e| anyhow::anyhow!("import_tarball failed: {e}"))?
        }
    } else {
        bail!("layer source '{}' does not exist", source.display());
    };

    sync_provider
        .publish_local_layer(layer_id)
        .map_err(|e| anyhow::anyhow!("publish_local_layer failed: {e}"))?;
    Ok(rec)
}

/// Parse `<layer_id>=<path>` specs and run offline compaction (`stratabox-daemon layer compact`).
pub fn compact_layer_specs(
    output_dir: &Path,
    threshold_bytes: u64,
    specs: &[String],
) -> Result<Vec<CompactedLayerSummary>> {
    let mut inputs = Vec::with_capacity(specs.len());
    for raw in specs {
        let (id, path_str) = raw.split_once('=').with_context(|| {
            format!("invalid --layer spec '{raw}'; expected '<layer_id>=<path>'")
        })?;
        let p = PathBuf::from(path_str);
        if p.is_dir() {
            inputs.push(CompactionInputLayer::from_dir(id.trim(), p));
        } else if p.to_string_lossy().ends_with(".erofs") {
            inputs.push(CompactionInputLayer::from_erofs(id.trim(), p, None));
        } else {
            inputs.push(CompactionInputLayer::from_tarball(id.trim(), p));
        }
    }

    let compacted = compact_layers(&inputs, output_dir, threshold_bytes)
        .map_err(|e| anyhow::anyhow!("compact_layers failed: {e}"))?;

    Ok(compacted
        .into_iter()
        .map(|c| CompactedLayerSummary {
            compacted_layer_id: c.compacted_layer_id,
            merged_layer_ids: c.merged_layer_ids,
            input_bytes_sum: c.input_bytes_sum,
            erofs_path: c.artifact.image_path,
            erofs_size_bytes: c.artifact.image_size_bytes,
            sha256: c.artifact.sha256,
        })
        .collect())
}
