#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skill {
    pub name: String,
    pub description: String,
    pub instructions: String,
    pub directory: PathBuf,
    pub documents: Vec<PathBuf>,
}

#[derive(Clone, Debug, Default)]
pub struct SkillBook {
    pub skills: BTreeMap<String, Skill>,
}

#[derive(Debug, Error)]
pub enum SkillError {
    #[error("skill directory could not be read: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid skill definition: {0}")]
    Invalid(String),
}

impl SkillBook {
    pub fn load(root: &Path) -> Result<Self, SkillError> {
        let mut book = Self::default();
        if !root.is_dir() {
            return Ok(book);
        }
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() && !entry.file_type()?.is_symlink() {
                let path = entry.path().join("SKILL.md");
                if path.is_file() {
                    let skill = parse_skill(&path)?;
                    if book.skills.insert(skill.name.clone(), skill).is_some() {
                        return Err(SkillError::Invalid("duplicate skill name".into()));
                    }
                }
            }
        }
        Ok(book)
    }

    pub fn index(&self) -> String {
        self.skills
            .values()
            .map(|skill| format!("{}\n{}", skill.name, skill.description))
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    pub fn required(&self, names: &[&str]) -> Vec<&Skill> {
        names
            .iter()
            .filter_map(|name| self.skills.get(*name))
            .collect()
    }
}

fn valid_relative(path: &Path) -> bool {
    !path.is_absolute()
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

pub fn parse_skill(path: &Path) -> Result<Skill, SkillError> {
    let text = fs::read_to_string(path)?;
    let directory = path
        .parent()
        .ok_or_else(|| SkillError::Invalid("skill file has no parent".into()))?
        .to_path_buf();
    let mut name = directory
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let mut description = String::new();
    let mut body = text.as_str();
    if let Some(rest) = text.strip_prefix("---\n")
        && let Some(end) = rest.find("\n---")
    {
        let metadata = &rest[..end];
        body = rest[end + 4..].trim_start_matches(['\r', '\n']);
        for line in metadata.lines() {
            if let Some(value) = line.strip_prefix("name:") {
                name = value.trim().to_lowercase();
            }
            if let Some(value) = line.strip_prefix("description:") {
                description = value.trim().to_owned();
            }
        }
    }
    if name.is_empty()
        || !name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
    {
        return Err(SkillError::Invalid(format!("invalid skill name {name}")));
    }
    let mut documents = Vec::new();
    for line in body.lines() {
        for part in line.split(&['(', ')', '[', ']', '"', '\''][..]) {
            if part.ends_with(".md") && part != "SKILL.md" {
                let candidate = PathBuf::from(part.trim());
                if !valid_relative(&candidate) {
                    return Err(SkillError::Invalid(format!(
                        "unconfined document reference {part}"
                    )));
                }
                let candidate = directory.join(candidate);
                if candidate.is_file()
                    && fs::symlink_metadata(&candidate)?.file_type().is_file()
                    && !documents.contains(&candidate)
                {
                    documents.push(candidate);
                }
            }
        }
    }
    Ok(Skill {
        name,
        description,
        instructions: body.to_owned(),
        directory,
        documents,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frontmatter_and_bounded_references_are_parsed() {
        let directory = tempfile::tempdir().unwrap();
        let skill = directory.path().join("evidence");
        fs::create_dir(&skill).unwrap();
        fs::write(skill.join("SKILL.md"), "---\nname: evidence\ndescription: verify verbatim quotes\n---\n# use\nread [the guide](guide.md)\n").unwrap();
        fs::write(skill.join("guide.md"), "quoted evidence only").unwrap();
        let book = SkillBook::load(directory.path()).unwrap();
        assert_eq!(
            book.skills["evidence"].description,
            "verify verbatim quotes"
        );
        assert_eq!(book.skills["evidence"].documents.len(), 1);
        assert!(book.index().contains("evidence"));
    }

    #[test]
    fn traversal_references_are_refused() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("SKILL.md"),
            "---\nname: evidence\n---\n[bad](../outside.md)",
        )
        .unwrap();
        assert!(parse_skill(&directory.path().join("SKILL.md")).is_err());
    }
}
