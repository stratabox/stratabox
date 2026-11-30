//! Layer record lookup, composite stack expansion, and RAII L2 chunk/blob pin registration.

use crate::backing::LayerPinGuard;
use crate::oci::normalize_oci_layer_id;
use crate::provider::{LayerBacking, LayerRecord, LinuxStorageProvider};
use std::collections::HashSet;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::LayerKind;

impl LinuxStorageProvider {
    pub(in crate::provider) fn resolve_layer_record(
        &self,
        layer_id: &str,
    ) -> ApiResult<Arc<LayerRecord>> {
        if let Some(rec) = self.inner.catalog.get(layer_id) {
            return Ok(Arc::clone(rec.value()));
        }

        let (canonical_id, had_scheme) = normalize_oci_layer_id(layer_id);
        if canonical_id != layer_id {
            if let Some(rec) = self.inner.catalog.get(canonical_id) {
                let target = (**rec.value()).clone();
                drop(rec);
                return Ok(self.alias_catalog_layer(layer_id, &target));
            }
        }

        // Check remote store (`S3RangeBackend` / `LocalDirBackend`) for canonical converted
        // layer manifest, VM block snapshot, or raw VM disk blob. If present, prefetch compact
        // metadata (`layer_manifest.json` + `meta.erofs`) and mount via 256 KiB Range chunks.
        if let Some(bs) = &self.inner.backing_store {
            if bs.has_layer(layer_id) {
                return self.register_on_demand_remote_layer_arc(layer_id);
            }
            if canonical_id != layer_id && bs.has_layer(canonical_id) {
                let canon_rec = self.register_on_demand_remote_layer_arc(canonical_id)?;
                return Ok(self.alias_catalog_layer(layer_id, &canon_rec));
            }
            if bs.has_block_snapshot(layer_id) {
                self.register_vm_block_snapshot(layer_id, LayerKind::Workspace, layer_id)?;
                if let Some(rec) = self.inner.catalog.get(layer_id) {
                    return Ok(Arc::clone(rec.value()));
                }
            }
            if bs.has_raw_blob(layer_id) {
                self.register_vm_disk_blob(layer_id, LayerKind::Base, layer_id)?;
                if let Some(rec) = self.inner.catalog.get(layer_id) {
                    return Ok(Arc::clone(rec.value()));
                }
            }
        }

        // On remote miss, acquire singleflight lock for `canonical_id`, convert OCI image
        // to 256 KiB chunked EROFS + manifest, upload atomically to remote store, and mount.
        if let Some(oci_res) = self.try_auto_convert_oci_on_miss(layer_id, canonical_id, had_scheme)
        {
            return oci_res;
        }

        Err(ApiError::not_found(format!(
            "layer {layer_id:?} not found in node catalog or backing store"
        )))
    }

    pub(in crate::provider) fn expand_layer_top_to_bottom(
        &self,
        layer_id: &str,
    ) -> ApiResult<Vec<Arc<LayerRecord>>> {
        let rec = self.resolve_layer_record(layer_id)?;
        match &rec.backing {
            LayerBacking::CompositeStack { bottom_to_top_ids } => {
                let mut out = Vec::with_capacity(bottom_to_top_ids.len());
                for sub_id in bottom_to_top_ids.iter().rev() {
                    out.extend(self.expand_layer_top_to_bottom(sub_id)?);
                }
                Ok(out)
            }
            _ => Ok(vec![rec]),
        }
    }

    pub(super) fn pin_resolved_layer_records(
        &self,
        requested_id: &str,
        records: &[Arc<LayerRecord>],
        layer_pins: &mut Vec<LayerPinGuard>,
        pinned_layers: &mut HashSet<String>,
        pinned_blobs: &mut HashSet<String>,
    ) {
        let bs = self.inner.effective_block_store();
        let evictor = bs.evictor();

        if pinned_layers.insert(requested_id.to_string()) {
            layer_pins.push(evictor.pin_layer(requested_id));
        }
        let (canonical_id, _) = normalize_oci_layer_id(requested_id);
        if canonical_id != requested_id && pinned_layers.insert(canonical_id.to_string()) {
            layer_pins.push(evictor.pin_layer(canonical_id));
        }

        for rec in records {
            if pinned_layers.insert(rec.layer_id.clone()) {
                layer_pins.push(evictor.pin_layer(&rec.layer_id));
            }
            if let LayerBacking::ErofsMultiDev {
                blob_id: Some(bid), ..
            } = &rec.backing
            {
                evictor.register_layer_blob(&rec.layer_id, bid);
                evictor.register_layer_blob(requested_id, bid);
                if pinned_blobs.insert(bid.clone()) {
                    layer_pins.push(evictor.pin_blob(bid));
                }
            }
            if let Some(vm_rec) = self.inner.vm_block_catalog.get(&rec.layer_id) {
                if let Some(bid) = &vm_rec.base_blob_id {
                    if pinned_blobs.insert(bid.clone()) {
                        layer_pins.push(evictor.pin_blob(bid));
                    }
                }
                if let Some(sid) = &vm_rec.snapshot_id {
                    if let Ok(snap) = bs.get_block_snapshot(sid) {
                        if pinned_blobs.insert(snap.delta_blob_id.clone()) {
                            layer_pins.push(evictor.pin_blob(&snap.delta_blob_id));
                        }
                        if let Some(base_b) = &snap.base_blob_id {
                            if pinned_blobs.insert(base_b.clone()) {
                                layer_pins.push(evictor.pin_blob(base_b));
                            }
                        }
                        for anc_id in &snap.parent_snapshots {
                            if let Ok(anc_snap) = bs.get_block_snapshot(anc_id) {
                                if pinned_blobs.insert(anc_snap.delta_blob_id.clone()) {
                                    layer_pins.push(evictor.pin_blob(&anc_snap.delta_blob_id));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
