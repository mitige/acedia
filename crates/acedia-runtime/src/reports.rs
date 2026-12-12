#![forbid(unsafe_code)]
//! Operator reports are outside the agent's writable task root. No caller
//! supplies a path or a detached document to publish.

use super::{AppRuntime, RuntimeError};
use acedia_core::{FindingTarget, TaskTarget};

#[cfg(unix)]
use super::WORKSPACE_ID;
#[cfg(unix)]
use acedia_integrations::{ReportFormat, generate_finding_report, generate_report};
#[cfg(unix)]
pub(super) use local::open_home;

impl AppRuntime {
    /// A later finding may be included, but a stale desktop or an unsaved
    /// report must not overwrite the last exported copy. Compare only what
    /// the operator exports, not unrelated activity or other tasks.
    pub fn export_report(&self, target: TaskTarget) -> Result<(), RuntimeError> {
        self.publish_report(target, None)
    }

    pub fn export_finding_report(&self, target: FindingTarget) -> Result<(), RuntimeError> {
        self.publish_report(target.task, Some(target))
    }

    #[cfg(unix)]
    fn publish_report(
        &self,
        target: TaskTarget,
        finding: Option<FindingTarget>,
    ) -> Result<(), RuntimeError> {
        // Recompute the target against both authoritative copies. In particular
        // a second report can replace the text without changing evidence_version.
        let render = |workspace: &acedia_core::Workspace| {
            if workspace.task_target(target.id) != Some(target) {
                return Err(RuntimeError::SelectionChanged);
            }
            match finding {
                Some(row) if workspace.finding_target(target.id, row.id) != Some(row) => {
                    return Err(RuntimeError::Message(
                        "the finding changed; review it before exporting".into(),
                    ));
                }
                Some(row) => generate_finding_report(workspace, target.id, row.id),
                None => generate_report(workspace, target.id, ReportFormat::Markdown),
            }
            .map_err(|_| RuntimeError::ReportPublication)
        };
        let workspace = self.workspace.read();
        let markdown = render(&workspace)?;
        let revision = self.revision.lock();
        self.database
            .with_current_workspace(WORKSPACE_ID, *revision, |saved| {
                if render(saved).as_ref().ok() != Some(&markdown) {
                    return Err(RuntimeError::Message(
                        "save the current task before exporting its report".into(),
                    ));
                }
                let home = self
                    .report_home
                    .as_deref()
                    .ok_or(RuntimeError::ReportPublication)?;
                let document = match finding {
                    None => local::Document::Task(target.id),
                    Some(row) => local::Document::Finding(row),
                };
                local::publish(home, self.home(), document, markdown.as_bytes())
            })?
    }

    #[cfg(not(unix))]
    fn publish_report(
        &self,
        _target: TaskTarget,
        _finding: Option<FindingTarget>,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::Message(
            "private report publication is unavailable on this platform".into(),
        ))
    }
}

#[cfg(unix)]
mod local {
    use super::RuntimeError;
    use acedia_core::Id;
    use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;
    use rustix::process::geteuid;
    use std::fs::File;
    use std::io::{self, Write};
    use std::os::fd::OwnedFd;
    use std::path::{Component, Path};

    const DIR: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::CLOEXEC)
        .union(OFlags::NOFOLLOW);

    pub(crate) fn open_home(path: &Path) -> io::Result<OwnedFd> {
        let mut dir = fs::open(
            if path.is_absolute() { "/" } else { "." },
            DIR,
            Mode::empty(),
        )?;
        for part in path.components() {
            match part {
                Component::RootDir | Component::CurDir => (),
                Component::Normal(name) => dir = fs::openat(&dir, name, DIR, Mode::empty())?,
                _ => return Err(Errno::INVAL.into()),
            }
        }
        check_dir(&dir, 0o022)?;
        Ok(dir)
    }

    fn check_dir(dir: &OwnedFd, forbidden: rustix::fs::RawMode) -> io::Result<()> {
        let stat = fs::fstat(dir)?;
        if stat.st_uid != geteuid().as_raw() || (stat.st_mode & forbidden) != 0 {
            return Err(Errno::ACCESS.into());
        }
        Ok(())
    }

    fn same_dir(a: &OwnedFd, b: &OwnedFd) -> io::Result<()> {
        let a = fs::fstat(a)?;
        let b = fs::fstat(b)?;
        if a.st_dev != b.st_dev || a.st_ino != b.st_ino {
            return Err(Errno::INVAL.into());
        }
        Ok(())
    }

    fn destination(dir: &OwnedFd, name: &str) -> io::Result<()> {
        match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => Ok(()),
            Ok(stat)
                if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                    && stat.st_uid == geteuid().as_raw()
                    && stat.st_nlink == 1 =>
            {
                Ok(())
            }
            Ok(_) => Err(Errno::INVAL.into()),
            Err(e) => Err(e.into()),
        }
    }

    pub(super) enum Document {
        Task(Id),
        Finding(acedia_core::FindingTarget),
    }

    fn replace(
        home: &OwnedFd,
        path: &Path,
        document: Document,
        bytes: &[u8],
    ) -> io::Result<OwnedFd> {
        same_dir(home, &open_home(path)?)?;
        match fs::mkdirat(home, "reports", Mode::RWXU) {
            Ok(()) => fs::fsync(home)?,
            Err(Errno::EXIST) => (),
            Err(e) => return Err(e.into()),
        }
        let dir = fs::openat(home, "reports", DIR, Mode::empty())?;
        check_dir(&dir, 0o077)?;
        let name = match document {
            Document::Task(id) => format!("{id}.md"),
            Document::Finding(target) => target.filename(),
        };
        destination(&dir, &name)?;
        let stage = format!(".report-{}.tmp", Id::new_v4());
        let fd = fs::openat(
            &dir,
            stage.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        let mut file = File::from(fd);
        let result: io::Result<()> = (|| {
            file.write_all(bytes)?;
            file.sync_all()?;
            same_dir(home, &open_home(path)?)?;
            same_dir(&dir, &fs::openat(home, "reports", DIR, Mode::empty())?)?;
            check_dir(&dir, 0o077)?;
            let opened = fs::fstat(&file)?;
            let staged = fs::statat(&dir, stage.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
            if staged.st_dev != opened.st_dev
                || staged.st_ino != opened.st_ino
                || staged.st_nlink != 1
            {
                return Err(Errno::INVAL.into());
            }
            destination(&dir, &name)?;
            fs::renameat(&dir, stage.as_str(), &dir, name.as_str())?;
            Ok(())
        })();
        if let Err(e) = result {
            let _ = fs::unlinkat(&dir, stage.as_str(), AtFlags::empty());
            return Err(e);
        }
        Ok(dir)
    }

    pub(super) fn publish(
        home: &OwnedFd,
        path: &Path,
        document: Document,
        bytes: &[u8],
    ) -> Result<(), RuntimeError> {
        let dir =
            replace(home, path, document, bytes).map_err(|_| RuntimeError::ReportPublication)?;
        fs::fsync(dir).map_err(|_| RuntimeError::ReportSync)
    }
}
