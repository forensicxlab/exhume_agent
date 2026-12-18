//! Local PDF preprocessing. No shell or inference service is involved.
use crate::{team::DocumentTools, ui::UiHandle};
use anyhow::{bail, Context, Result};
use exhume_artefacts::formats::document::{Passage, MAX_TEXT_BYTES};
use std::{path::Path, process::Stdio};
use tokio::{io::AsyncReadExt, process::Command};

async fn run(program: &str, args: &[&str], limit: usize) -> Result<String> {
    let mut command = Command::new(program);
    command.env_clear();
    for key in [
        "PATH",
        "SYSTEMROOT",
        "SystemRoot",
        "TEMP",
        "TMP",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "TESSDATA_PREFIX",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let mut child = command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("Document dependency unavailable: {program}"))?;
    let stdout = child
        .stdout
        .take()
        .context("Missing document process stdout")?;
    let stderr = child
        .stderr
        .take()
        .context("Missing document process stderr")?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let read_out = async {
        stdout.take(limit as u64 + 1).read_to_end(&mut out).await?;
        if out.len() > limit {
            bail!("Document tool output exceeds limit");
        }
        Ok::<_, anyhow::Error>(())
    };
    let read_err = async {
        stderr.take(16_385).read_to_end(&mut err).await?;
        if err.len() > 16_384 {
            bail!("Document diagnostic exceeds limit");
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(read_out, read_err)?;
    if !child.wait().await?.success() {
        bail!("Document tool failed: {program}");
    }
    let mut output = String::from_utf8(out).context("Document tool returned invalid UTF-8")?;
    if args == ["-v"] || args == ["--version"] {
        output.push_str(&String::from_utf8(err).context("Document version is not UTF-8")?);
    }
    Ok(output)
}

pub struct PdfOutput {
    pub passages: Vec<Passage>,
    pub limitations: Vec<String>,
    pub versions: Vec<String>,
}

/// Agent entry point: consent is bound to this file and this bounded external pipeline.
/// Native text/DOCX decoding does not use this gate because it launches no processes.
pub(crate) async fn pdf_for_task(
    path: &Path,
    tools: &DocumentTools,
    ui: Option<&UiHandle>,
) -> Result<PdfOutput> {
    let prompt = format!(
        "Allow external document tools on this extracted file?\n\nFile: {}\n\nPrograms (direct execution, no shell):\nPDF metadata: {}\nPDF text: {}\nPage rendering: {}\nOCR: {}\n\nScope: version checks, metadata, native text and OCR for pages 1–20 at most; rendered pages use a temporary directory. Original evidence is read-only. This approval applies only to this file-analysis task.",
        path.display(), tools.pdfinfo, tools.pdftotext, tools.pdftoppm, tools.tesseract
    );
    let allowed = match ui {
        Some(ui) => ui.request_approval(prompt).await,
        None => false,
    };
    if !allowed {
        bail!("External PDF/OCR tools were not approved; no document process was started");
    }
    pdf(path, tools).await
}

/// Processes at most twenty pages, preserving page numbers and marking sampled coverage.
/// The caller must impose a deadline; dropping this future kills the active subprocess.
pub async fn pdf(path: &Path, tools: &DocumentTools) -> Result<PdfOutput> {
    let mut versions = Vec::new();
    for (program, flag) in [
        (&tools.pdfinfo, "-v"),
        (&tools.pdftotext, "-v"),
        (&tools.pdftoppm, "-v"),
        (&tools.tesseract, "--version"),
    ] {
        let version = run(program, &[flag], 65_536).await?;
        versions.push(format!(
            "{program}: {}",
            version.lines().take(2).collect::<Vec<_>>().join(" ")
        ));
    }
    let path = path.to_str().context("Non-Unicode extracted PDF path")?;
    let info = run(&tools.pdfinfo, &[path], 65_536).await?;
    let pages: usize = info
        .lines()
        .find_map(|s| s.strip_prefix("Pages:"))
        .context("PDF page count unavailable")?
        .trim()
        .parse()?;
    if pages == 0 || pages > 100_000 {
        bail!("Invalid PDF page count");
    }
    let dir = tempfile::tempdir()?;
    let mut passages = Vec::new();
    let mut total = 0usize;
    let mut limitations = vec!["DOCX/PDF extraction omits embedded attachments, annotations and unsupported document structures. OCR text may contain recognition errors.".into()];
    if pages > 20 {
        limitations.push(format!(
            "Examined pages 1–20 of {pages}; remaining pages were not processed."
        ));
    }
    for page in 1..=pages.min(20) {
        let number = page.to_string();
        let mut text = run(
            &tools.pdftotext,
            &["-f", &number, "-l", &number, "-enc", "UTF-8", path, "-"],
            MAX_TEXT_BYTES,
        )
        .await?;
        // Always OCR the rendered page as well: mixed PDFs can contain both text and scans.
        let prefix = dir.path().join(format!("page-{page}"));
        let prefix = prefix.to_str().context("Non-Unicode temporary PDF path")?;
        run(
            &tools.pdftoppm,
            &[
                "-f",
                &number,
                "-l",
                &number,
                "-singlefile",
                "-scale-to",
                "1600",
                "-png",
                path,
                prefix,
            ],
            1024,
        )
        .await?;
        let image = format!("{prefix}.png");
        if tokio::fs::metadata(&image).await?.len() > 20 * 1024 * 1024 {
            bail!("Rendered PDF page exceeds limit");
        }
        let ocr = run(&tools.tesseract, &[&image, "stdout"], MAX_TEXT_BYTES).await?;
        if !ocr.trim().is_empty() {
            text.push_str("\n[OCR of rendered page; may duplicate native text]\n");
            text.push_str(&ocr);
        }
        total = total.saturating_add(text.len());
        if total > MAX_TEXT_BYTES {
            limitations.push(format!(
                "Context limit reached before page {page}; subsequent pages were not included."
            ));
            break;
        }
        passages.push(Passage {
            locator: format!("page:{page}"),
            text,
        });
    }
    if passages.is_empty() {
        bail!("No document pages fit the bounded context");
    }
    Ok(PdfOutput {
        passages,
        limitations,
        versions,
    })
}

pub async fn readiness(tools: &DocumentTools) -> Vec<String> {
    let mut missing = Vec::new();
    for (program, args) in [
        (&tools.pdfinfo, vec!["-v"]),
        (&tools.pdftotext, vec!["-v"]),
        (&tools.pdftoppm, vec!["-v"]),
        (&tools.tesseract, vec!["--version"]),
    ] {
        if !tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run(program, &args, 65_536),
        )
        .await
        .is_ok_and(|r| r.is_ok())
        {
            missing.push(program.clone());
        }
    }
    missing
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn script(dir: &Path, name: &str, body: &str) -> String {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\nif [ \"$1\" = \"-v\" ] || [ \"$1\" = \"--version\" ]; then printf 'synthetic document tool 1\\n'; exit 0; fi\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path.to_str().unwrap().into()
    }
    #[tokio::test]
    async fn agent_pdf_pipeline_starts_no_process_without_machine_approval() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("executed");
        let program = script(
            dir.path(),
            "denied-decoder",
            &format!("touch '{}'", marker.display()),
        );
        let tools = DocumentTools {
            pdfinfo: program.clone(),
            pdftotext: program.clone(),
            pdftoppm: program.clone(),
            tesseract: program,
        };
        let file = dir.path().join("file.pdf");
        let error = pdf_for_task(&file, &tools, None).await.err().unwrap();
        assert!(error.to_string().contains("not approved"));
        let (ui, mut events) = UiHandle::channel_with_context("pdf-denied", 1, 16);
        let run = tokio::spawn(async move { pdf_for_task(&file, &tools, Some(&ui)).await });
        while let Some(event) = events.recv().await {
            if let crate::ui::UiEvent::ApprovalRequest { request, .. } = event {
                assert!(request.prompt.contains("denied-decoder"));
                request.responder.send(false).unwrap();
                break;
            }
        }
        assert!(run.await.unwrap().is_err());
        assert!(!marker.exists());
    }
    #[tokio::test]
    async fn pdf_pipeline_preserves_page_locators_and_reports_page_cap() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("fixture.pdf");
        std::fs::write(&source, b"%PDF-synthetic-orchestration-fixture").unwrap();
        let tools = DocumentTools {
            pdfinfo: script(dir.path(), "info", "printf 'Pages: 21\\n'"),
            pdftotext: script(dir.path(), "text", "printf 'native page text'"),
            pdftoppm: script(
                dir.path(),
                "render",
                "for last do :; done; printf 'synthetic pixels' > \"$last.png\"",
            ),
            tesseract: script(dir.path(), "ocr", "printf 'recognized scan text'"),
        };
        let (ui, mut events) = UiHandle::channel_with_context("pdf-approved", 1, 16);
        let task = tokio::spawn(async move { pdf_for_task(&source, &tools, Some(&ui)).await });
        while let Some(event) = events.recv().await {
            if let crate::ui::UiEvent::ApprovalRequest { request, .. } = event {
                assert!(request.prompt.contains("fixture.pdf"));
                request.responder.send(true).unwrap();
                break;
            }
        }
        let output = task.await.unwrap().unwrap();
        let passages = output.passages;
        let issues = output.limitations;
        assert_eq!(passages.len(), 20);
        assert_eq!(passages[19].locator, "page:20");
        assert!(passages[0].text.contains("native page text"));
        assert!(passages[0].text.contains("recognized scan text"));
        assert!(issues.iter().any(|s| s.contains("of 21")));
    }
    #[tokio::test]
    async fn tool_failures_and_output_limits_are_explicit() {
        let dir = tempfile::tempdir().unwrap();
        let bad = script(dir.path(), "fail", "exit 2");
        assert!(run(&bad, &[], 100).await.is_err());
        let large = script(dir.path(), "large", "printf '0123456789'");
        assert!(run(&large, &[], 4).await.is_err());
        assert!(run("/missing/exhume-document-tool", &[], 100)
            .await
            .unwrap_err()
            .to_string()
            .contains("unavailable"));
    }
}
