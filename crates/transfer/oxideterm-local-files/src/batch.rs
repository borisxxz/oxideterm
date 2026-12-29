use super::{
    ArchiveEntryOutcome, CopyNames, LocalBatchProgress, LocalClipboardMode,
    archive::compress_archive, extract_local_archive, local_file_audit_context,
    operations::copy_batch_tree, paths::check_move_destination,
};
use oxideterm_audit::{AuditContext, AuditSource};
use std::path::Path;

pub fn paste_local_files(
    sources: Vec<String>,
    destination: String,
    mode: LocalClipboardMode,
    total: usize,
    audit_context: Option<AuditContext>,
    mut notify: impl FnMut(LocalBatchProgress),
) -> Result<(), String> {
    let mut audit = oxideterm_audit::AuditOperation::in_context(
        audit_context.as_ref(),
        oxideterm_audit::AuditCategory::File,
        if mode == LocalClipboardMode::Cut {
            "file_move"
        } else {
            "file_copy"
        },
        Some(&format!(
            "destination={destination}; sources={}",
            sources.len()
        )),
    );
    let child_context = audit_context.map(|mut context| {
        context.parent_id = audit.id().map(str::to_owned);
        context
    });
    let done = std::cell::Cell::new(0usize);
    let bytes = std::cell::Cell::new(0u64);
    let copied = std::cell::Cell::new(false);
    let mut names = CopyNames::default();
    let discovered = std::cell::Cell::new(sources.len());
    let mut attempted_source = None;
    let mut failed_object = None;
    let result: Result<(), String> = (|| {
        for source in &sources {
            attempted_source = Some(source.as_str());
            let source_path = std::path::Path::new(source);
            let Some(name) = source_path.file_name() else {
                return Err("Source has no file name".to_string());
            };
            let target = names.available(Path::new(&destination).join(name), |p| {
                p.symlink_metadata().is_ok()
            });
            let mut progress = |path: &std::path::Path, copied_bytes: Option<u64>| {
                if let Some(copied_bytes) = copied_bytes {
                    done.set(done.get() + 1);
                    bytes.set(bytes.get().saturating_add(copied_bytes));
                    copied.set(true);
                } else {
                    failed_object = Some(path.to_string_lossy().into_owned());
                }
                if let Some(context) = child_context.as_ref() {
                    let relative = path
                        .strip_prefix(source_path)
                        .unwrap_or_else(|_| std::path::Path::new(""));
                    let copied_to = if relative.as_os_str().is_empty() {
                        target.clone()
                    } else {
                        target.join(relative)
                    };
                    context
                        .operation(
                            oxideterm_audit::AuditCategory::File,
                            "file_copy",
                            Some(&format!("{} → {}", path.display(), copied_to.display())),
                        )
                        .finish(
                            if copied_bytes.is_some() {
                                oxideterm_audit::AuditOutcome::Succeeded
                            } else {
                                oxideterm_audit::AuditOutcome::Failed
                            },
                            oxideterm_audit::AuditEvidence::Protocol,
                            None,
                            copied_bytes,
                        );
                }
                if copied_bytes.is_none() {
                    return;
                }
                let file_name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().to_string())
                    .unwrap_or_default();
                notify(LocalBatchProgress {
                    total: discovered.get(),
                    current: done.get(),
                    file_name,
                });
            };
            if mode == LocalClipboardMode::Cut {
                check_move_destination(source_path, &target)
                    .inspect_err(|_| progress(source_path, None))
                    .map_err(|err| err.to_string())?;
                match std::fs::rename(source_path, &target) {
                    Ok(()) => {
                        done.set(done.get() + 1);
                        if let Some(context) = child_context.as_ref() {
                            context
                                .operation(
                                    oxideterm_audit::AuditCategory::File,
                                    "file_move",
                                    Some(&format!(
                                        "{} → {}",
                                        source_path.display(),
                                        target.display()
                                    )),
                                )
                                .finish(
                                    oxideterm_audit::AuditOutcome::Succeeded,
                                    oxideterm_audit::AuditEvidence::Protocol,
                                    None,
                                    None,
                                );
                        }
                        notify(LocalBatchProgress {
                            total: discovered.get(),
                            current: done.get(),
                            file_name: name.to_string_lossy().into_owned(),
                        });
                        Ok(())
                    }
                    Err(_) => {
                        copy_batch_tree(source_path, &target, &discovered, &mut progress)
                            .map_err(|error| error.to_string())?;
                        let removal = if source_path.is_dir() {
                            std::fs::remove_dir_all(source_path)
                        } else {
                            std::fs::remove_file(source_path)
                        };
                        if removal.is_ok() {
                            if let Some(context) = child_context.as_ref() {
                                context
                                    .operation(
                                        oxideterm_audit::AuditCategory::File,
                                        "file_move",
                                        Some(&format!(
                                            "{} → {}",
                                            source_path.display(),
                                            target.display()
                                        )),
                                    )
                                    .finish(
                                        oxideterm_audit::AuditOutcome::Succeeded,
                                        oxideterm_audit::AuditEvidence::Protocol,
                                        None,
                                        None,
                                    );
                            }
                        } else if let Some(context) = child_context.as_ref() {
                            context
                                .operation(
                                    oxideterm_audit::AuditCategory::File,
                                    "file_move",
                                    Some(&format!(
                                        "{} → {}",
                                        source_path.display(),
                                        target.display()
                                    )),
                                )
                                .finish(
                                    oxideterm_audit::AuditOutcome::Partial,
                                    oxideterm_audit::AuditEvidence::Protocol,
                                    None,
                                    None,
                                );
                        }
                        removal.map_err(|error| error.to_string())
                    }
                }
            } else {
                copy_batch_tree(source_path, &target, &discovered, &mut progress)
                    .map_err(|error| error.to_string())
            }?;
        }
        Ok(())
    })();
    let total = total.max(discovered.get());
    audit.summary(&format!("destination={destination}; sources={}; completed_objects={}; estimated_objects={total}; failed_object={}; copied_bytes={}", sources.len(), done.get(), if result.is_err() { failed_object.as_deref().or(attempted_source).unwrap_or("unknown") } else { "none" }, if copied.get() { bytes.get().to_string() } else { "unknown".into() }));
    audit.finish(
        if result.is_ok() {
            oxideterm_audit::AuditOutcome::Succeeded
        } else if done.get() > 0 {
            oxideterm_audit::AuditOutcome::Partial
        } else {
            oxideterm_audit::AuditOutcome::Failed
        },
        oxideterm_audit::AuditEvidence::Protocol,
        None,
        copied.get().then_some(bytes.get()),
    );
    result
}

pub fn duplicate_local_files(
    paths: Vec<String>,
    total: usize,
    audit_context: Option<AuditContext>,
    mut notify: impl FnMut(LocalBatchProgress),
) -> Result<(), String> {
    let mut done = 0usize;
    let mut bytes = 0u64;
    let mut audit = oxideterm_audit::AuditOperation::in_context(
        audit_context.as_ref(),
        oxideterm_audit::AuditCategory::File,
        "file_copy",
        Some(&format!("sources={}; mode=duplicate", paths.len())),
    );
    let child_context = audit_context.map(|mut context| {
        context.parent_id = audit.id().map(str::to_owned);
        context
    });
    let mut names = CopyNames::default();
    let discovered = std::cell::Cell::new(paths.len());
    let mut attempted_source = None;
    let mut failed_object = None;
    let result: Result<(), String> = (|| {
        for path in &paths {
            attempted_source = Some(path.as_str());
            let source = std::path::Path::new(&path);
            let target = names.available(source.to_owned(), |p| p.symlink_metadata().is_ok());
            let mut progress = |path: &std::path::Path, copied_bytes: Option<u64>| {
                if let Some(copied_bytes) = copied_bytes {
                    done += 1;
                    bytes = bytes.saturating_add(copied_bytes);
                } else {
                    failed_object = Some(path.to_string_lossy().into_owned());
                }
                if let Some(context) = child_context.as_ref() {
                    let relative = path
                        .strip_prefix(source)
                        .unwrap_or_else(|_| std::path::Path::new(""));
                    let copied_to = if relative.as_os_str().is_empty() {
                        target.clone()
                    } else {
                        target.join(relative)
                    };
                    context
                        .operation(
                            oxideterm_audit::AuditCategory::File,
                            "file_copy",
                            Some(&format!("{} → {}", path.display(), copied_to.display())),
                        )
                        .finish(
                            if copied_bytes.is_some() {
                                oxideterm_audit::AuditOutcome::Succeeded
                            } else {
                                oxideterm_audit::AuditOutcome::Failed
                            },
                            oxideterm_audit::AuditEvidence::Protocol,
                            None,
                            copied_bytes,
                        );
                }
                if copied_bytes.is_none() {
                    return;
                }
                let file_name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().to_string())
                    .unwrap_or_default();
                notify(LocalBatchProgress {
                    total: discovered.get(),
                    current: done,
                    file_name,
                });
            };
            copy_batch_tree(source, &target, &discovered, &mut progress)
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    })();
    let total = total.max(discovered.get());
    audit.summary(&format!("sources={}; completed_objects={done}; estimated_objects={total}; failed_object={}; copied_bytes={bytes}", paths.len(), if result.is_err() { failed_object.as_deref().or(attempted_source).unwrap_or("unknown") } else { "none" }));
    audit.finish(
        if result.is_ok() {
            oxideterm_audit::AuditOutcome::Succeeded
        } else if done > 0 {
            oxideterm_audit::AuditOutcome::Partial
        } else {
            oxideterm_audit::AuditOutcome::Failed
        },
        oxideterm_audit::AuditEvidence::Protocol,
        None,
        (done > 0).then_some(bytes),
    );
    result
}

pub fn copy_dropped_local_files(
    sources: Vec<String>,
    destination: String,
    total: usize,
    audit_context: Option<AuditContext>,
    mut notify: impl FnMut(LocalBatchProgress),
) -> Result<(), String> {
    let mut done = 0usize;
    let mut bytes = 0u64;
    let mut audit = oxideterm_audit::AuditOperation::in_context(
        audit_context.as_ref(),
        oxideterm_audit::AuditCategory::File,
        "file_copy",
        Some(&format!(
            "destination={destination}; sources={}; mode=drop",
            sources.len()
        )),
    );
    let child_context = audit_context.map(|mut context| {
        context.parent_id = audit.id().map(str::to_owned);
        context
    });
    let mut names = CopyNames::default();
    let discovered = std::cell::Cell::new(sources.len());
    let mut attempted_source = None;
    let mut failed_object = None;
    let result: Result<(), String> = (|| {
        for source in &sources {
            attempted_source = Some(source.as_str());
            let source_path = std::path::Path::new(source);
            let Some(name) = source_path.file_name() else {
                return Err("Source has no file name".to_string());
            };
            let target = names.available(Path::new(&destination).join(name), |p| {
                p.symlink_metadata().is_ok()
            });
            let mut progress = |path: &std::path::Path, copied_bytes: Option<u64>| {
                if let Some(copied_bytes) = copied_bytes {
                    done += 1;
                    bytes = bytes.saturating_add(copied_bytes);
                } else {
                    failed_object = Some(path.to_string_lossy().into_owned());
                }
                if let Some(context) = child_context.as_ref() {
                    let relative = path
                        .strip_prefix(source_path)
                        .unwrap_or_else(|_| std::path::Path::new(""));
                    let copied_to = if relative.as_os_str().is_empty() {
                        target.clone()
                    } else {
                        target.join(relative)
                    };
                    context
                        .operation(
                            oxideterm_audit::AuditCategory::File,
                            "file_copy",
                            Some(&format!("{} → {}", path.display(), copied_to.display())),
                        )
                        .finish(
                            if copied_bytes.is_some() {
                                oxideterm_audit::AuditOutcome::Succeeded
                            } else {
                                oxideterm_audit::AuditOutcome::Failed
                            },
                            oxideterm_audit::AuditEvidence::Protocol,
                            None,
                            copied_bytes,
                        );
                }
                if copied_bytes.is_none() {
                    return;
                }
                let file_name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().to_string())
                    .unwrap_or_default();
                notify(LocalBatchProgress {
                    total: discovered.get(),
                    current: done,
                    file_name,
                });
            };
            copy_batch_tree(source_path, &target, &discovered, &mut progress)
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    })();
    let total = total.max(discovered.get());
    audit.summary(&format!("destination={destination}; sources={}; completed_objects={done}; estimated_objects={total}; failed_object={}; copied_bytes={bytes}", sources.len(), if result.is_err() { failed_object.as_deref().or(attempted_source).unwrap_or("unknown") } else { "none" }));
    audit.finish(
        if result.is_ok() {
            oxideterm_audit::AuditOutcome::Succeeded
        } else if done > 0 {
            oxideterm_audit::AuditOutcome::Partial
        } else {
            oxideterm_audit::AuditOutcome::Failed
        },
        oxideterm_audit::AuditEvidence::Protocol,
        None,
        (done > 0).then_some(bytes),
    );
    result
}

pub fn compress_local_files_audited(paths: &[String], archive_path: &Path) -> Result<(), String> {
    let context = local_file_audit_context(AuditSource::User);
    let mut audit = oxideterm_audit::AuditOperation::in_context(
        context.as_ref(),
        oxideterm_audit::AuditCategory::File,
        "file_archive_create",
        Some(&format!(
            "archive={}; sources={}",
            archive_path.display(),
            paths.len()
        )),
    );
    let child_context = context.map(|mut context| {
        context.parent_id = audit.id().map(str::to_owned);
        context
    });
    // A completed entry only exists in the staged ZIP. Keep the original
    // order, but defer child results until the destination has been claimed.
    let mut entries = Vec::new();
    let result = compress_archive(
        paths,
        archive_path,
        // Another writer can claim the automatically selected name before publication.
        None,
        &mut |path, outcome| {
            if child_context.is_some() {
                entries.push((path.to_owned(), outcome));
            }
        },
    );
    let mut completed = 0usize;
    let mut skipped = 0usize;
    let mut input_bytes = 0u64;
    let mut failed_object = None;
    if let Some(context) = child_context {
        for (path, outcome) in entries {
            let mut detail = format!("{} → {}", path.display(), archive_path.display());
            let (audit_outcome, bytes) = match outcome {
                ArchiveEntryOutcome::Completed(bytes) if result.is_ok() => {
                    completed += 1;
                    input_bytes = input_bytes.saturating_add(bytes);
                    (oxideterm_audit::AuditOutcome::Succeeded, Some(bytes))
                }
                ArchiveEntryOutcome::Completed(_) => {
                    detail.push_str("; not_published");
                    (oxideterm_audit::AuditOutcome::Unchanged, None)
                }
                ArchiveEntryOutcome::Skipped => {
                    skipped += 1;
                    (oxideterm_audit::AuditOutcome::Unchanged, None)
                }
                ArchiveEntryOutcome::Failed => {
                    failed_object = Some(path.to_string_lossy().into_owned());
                    (oxideterm_audit::AuditOutcome::Failed, None)
                }
            };
            context
                .operation(
                    oxideterm_audit::AuditCategory::File,
                    "file_archive_create",
                    Some(&detail),
                )
                .finish(
                    audit_outcome,
                    oxideterm_audit::AuditEvidence::Protocol,
                    None,
                    bytes,
                );
        }
    }
    let archive_bytes = result
        .as_ref()
        .ok()
        .and_then(|_| std::fs::metadata(archive_path).ok())
        .map(|metadata| metadata.len());
    audit.summary(&format!("archive={}; requested_sources={}; completed_entries={completed}; skipped_entries={skipped}; failed_object={}; input_bytes={input_bytes}", archive_path.display(), paths.len(), failed_object.as_deref().unwrap_or("none")));
    audit.finish(
        if result.is_ok() && skipped == 0 {
            oxideterm_audit::AuditOutcome::Succeeded
        } else if result.is_ok() {
            oxideterm_audit::AuditOutcome::Partial
        } else {
            oxideterm_audit::AuditOutcome::Failed
        },
        oxideterm_audit::AuditEvidence::Protocol,
        None,
        archive_bytes,
    );
    result
}

pub fn extract_local_archive_audited(archive: &str, current_path: &str) -> Result<(), String> {
    let context = local_file_audit_context(AuditSource::User);
    let mut audit = oxideterm_audit::AuditOperation::in_context(
        context.as_ref(),
        oxideterm_audit::AuditCategory::File,
        "file_archive_extract",
        Some(&format!("archive={}; destination={current_path}", archive)),
    );
    let child_context = context.map(|mut context| {
        context.parent_id = audit.id().map(str::to_owned);
        context
    });
    let mut completed = 0usize;
    let mut skipped = 0usize;
    let mut written_bytes = 0u64;
    let mut failed_object = None;
    let result = extract_local_archive(archive, current_path, &mut |path, outcome| {
        let (audit_outcome, bytes) = match outcome {
            ArchiveEntryOutcome::Completed(bytes) => {
                completed += 1;
                written_bytes = written_bytes.saturating_add(bytes);
                (oxideterm_audit::AuditOutcome::Succeeded, Some(bytes))
            }
            ArchiveEntryOutcome::Skipped => {
                skipped += 1;
                (oxideterm_audit::AuditOutcome::Unchanged, None)
            }
            ArchiveEntryOutcome::Failed => {
                failed_object = Some(path.to_string_lossy().into_owned());
                (oxideterm_audit::AuditOutcome::Failed, None)
            }
        };
        if let Some(context) = child_context.as_ref() {
            context
                .operation(
                    oxideterm_audit::AuditCategory::File,
                    "file_archive_extract",
                    Some(&format!("{} → {}", archive, path.display())),
                )
                .finish(
                    audit_outcome,
                    oxideterm_audit::AuditEvidence::Protocol,
                    None,
                    bytes,
                );
        }
    });
    audit.summary(&format!("archive={}; destination={current_path}; completed_entries={completed}; skipped_entries={skipped}; failed_object={}", archive, failed_object.as_deref().unwrap_or("none")));
    audit.finish(
        if result.is_ok() && skipped == 0 {
            oxideterm_audit::AuditOutcome::Succeeded
        } else if completed > 0 || result.is_ok() {
            oxideterm_audit::AuditOutcome::Partial
        } else {
            oxideterm_audit::AuditOutcome::Failed
        },
        oxideterm_audit::AuditEvidence::Protocol,
        None,
        (completed > 0).then_some(written_bytes),
    );
    result
}

#[test]
fn compression_audits_only_published_entries_as_successful() {
    use oxideterm_audit::{
        AuditCategory, AuditError, AuditKeyProvider, AuditOutcome, AuditPolicy, AuditQuery,
        AuditService, AuditStore,
    };
    use zeroize::Zeroizing;

    struct Keys;
    impl AuditKeyProvider for Keys {
        fn load(&self, _: &str) -> Result<Zeroizing<Vec<u8>>, AuditError> {
            Ok(Zeroizing::new(vec![7; 32]))
        }

        fn create(&self, id: &str) -> Result<Zeroizing<Vec<u8>>, AuditError> {
            self.load(id)
        }
    }

    let root = tempfile::tempdir().unwrap();
    let database = root.path().join("audit.db");
    AuditStore::open(&database, &Keys)
        .unwrap()
        .set_policy(AuditPolicy {
            enabled: true,
            ..Default::default()
        })
        .unwrap();
    let first = root.path().join("file.txt");
    let missing = root.path().join("missing.txt");
    let duplicate = root.path().join("other/file.txt");
    std::fs::create_dir(root.path().join("other")).unwrap();
    std::fs::write(&first, b"abc").unwrap();
    std::fs::write(&duplicate, b"d").unwrap();
    let inputs = [first, missing, duplicate].map(|p| p.to_string_lossy().into_owned());
    let archive = root.path().join("out.zip");
    {
        let service = AuditService::with_key_provider(database.clone(), Keys).unwrap();
        let context = AuditContext::new(service.client(), AuditSource::User);
        AuditContext::with_sync_request(Some(&context), || {
            // A duplicate name fails after the first entry has been staged.
            assert!(compress_local_files_audited(&inputs, &archive).is_err());
            assert!(!archive.exists());
            compress_local_files_audited(&inputs[..2], &archive).unwrap();
        });
    }
    let records = AuditStore::open(&database, &Keys)
        .unwrap()
        .query(&AuditQuery {
            category: Some(AuditCategory::File),
            latest_only: true,
            limit: 20,
            ..Default::default()
        })
        .unwrap()
        .records;
    for (outcome, completed, children) in [
        (
            AuditOutcome::Failed,
            0,
            vec![
                (AuditOutcome::Unchanged, None, true),
                (AuditOutcome::Unchanged, None, false),
                (AuditOutcome::Failed, None, false),
            ],
        ),
        (
            AuditOutcome::Partial,
            1,
            vec![
                (AuditOutcome::Succeeded, Some(3), false),
                (AuditOutcome::Unchanged, None, false),
            ],
        ),
    ] {
        let parent = records
            .iter()
            .find(|r| {
                r.details.operation.as_ref().is_some_and(|op| {
                    op.parent_id.is_none()
                        && op.action == "file_archive_create"
                        && op.outcome == outcome
                })
            })
            .unwrap();
        let id = &parent.details.operation.as_ref().unwrap().id;
        let detail = parent.details.detail.as_ref().unwrap();
        assert!(detail.contains(&format!(
            "completed_entries={completed}; skipped_entries=1;"
        )));
        let entries: Vec<_> = records
            .iter()
            .rev()
            .filter_map(|r| {
                let op = r.details.operation.as_ref()?;
                let detail = r.details.detail.as_ref()?;
                (op.parent_id.as_ref() == Some(id)).then_some((
                    op.outcome,
                    op.bytes,
                    detail.ends_with("; not_published"),
                ))
            })
            .collect();
        assert_eq!(entries, children);
    }
}
