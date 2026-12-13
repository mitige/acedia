#![forbid(unsafe_code)]

use acedia_llm::{
    CompletionRequest, EnvironmentCredentials, HttpTransport, Message, Pool, Profile, ProviderKind,
    SecretRef,
};
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "acedia-llm",
    about = "standalone model profiles and completions",
    arg_required_else_help = true
)]
struct Cli {
    #[arg(long, help = "independent json profile configuration")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "create the default lore profile without starting a request")]
    Init,
    #[command(about = "list configured model profiles")]
    List,
    #[command(about = "add or update a model profile")]
    Add {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "openai")]
        provider: String,
        #[arg(long)]
        model: String,
        #[arg(long)]
        base_url: String,
        #[arg(long)]
        api_key_ref: Option<String>,
        /// profiles with a higher priority are tried first after the head of a chain
        #[arg(long, default_value_t = 0)]
        priority: i32,
        /// the input context window of the model in tokens. a request that cannot fit is not sent to it
        #[arg(long, alias = "input-tokens")]
        context_window: Option<u64>,
        /// the maximum output tokens per completion reply
        #[arg(long, alias = "output-tokens")]
        max_output_tokens: Option<u32>,
    },
    #[command(about = "send a direct completion through llm")]
    Complete {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "reply with ok")]
        prompt: String,
    },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Configuration {
    profiles: Vec<Profile>,
}

fn config_path(cli: &Cli) -> Result<PathBuf> {
    if let Some(path) = &cli.config {
        return Ok(path.clone());
    }
    if let Some(path) = std::env::var_os("ACEDIA_LLM_CONFIG") {
        return Ok(path.into());
    }
    let root = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .context("set --config, ACEDIA_LLM_CONFIG or a home directory")?;
    Ok(root.join("acedia-llm").join("profiles.json"))
}

fn load(path: &PathBuf) -> Result<Configuration> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(Configuration::default());
    };
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 1024 * 1024 {
        bail!("profile configuration must be a regular file no larger than 1 mib");
    }
    let bytes = std::fs::read(path)?;
    serde_json::from_slice(&bytes).with_context(|| format!("could not parse {}", path.display()))
}

fn save(path: &PathBuf, configuration: &Configuration) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension("json.tmp");
    std::fs::write(&temporary, serde_json::to_vec_pretty(configuration)?)?;
    std::fs::rename(temporary, path)?;
    Ok(())
}

fn kind(value: &str) -> Result<ProviderKind> {
    match value {
        "openai" => Ok(ProviderKind::OpenAi),
        "responses" | "openai_responses" | "openai-responses" => Ok(ProviderKind::OpenAiResponses),
        "anthropic" => Ok(ProviderKind::Anthropic),
        "ollama" => Ok(ProviderKind::Ollama),
        "bedrock" | "bedrock_gateway" => Ok(ProviderKind::BedrockGateway),
        other => bail!("unknown provider {other}"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let path = config_path(&cli)?;
    let mut configuration = load(&path)?;
    match cli.command {
        Command::Init => {
            if !configuration
                .profiles
                .iter()
                .any(|profile| profile.id == "lore")
            {
                configuration.profiles.push(Profile::lore());
            }
            save(&path, &configuration)?;
            println!("saved lore profile in {}", path.display());
        }
        Command::List => {
            for profile in configuration.profiles {
                let credential = if profile.api_key_ref.is_some() {
                    "reference"
                } else {
                    "keyless"
                };
                println!(
                    "{}\t{}\t{}\t{}\t{credential}",
                    profile.id,
                    profile.provider.label(),
                    profile.model,
                    profile.base_url
                );
            }
        }
        Command::Add {
            id,
            provider,
            model,
            base_url,
            api_key_ref,
            priority,
            context_window,
            max_output_tokens,
        } => {
            if id.is_empty() || model.is_empty() {
                bail!("profile id and model are required");
            }
            let url = url::Url::parse(&base_url)?;
            if !matches!(url.scheme(), "http" | "https") {
                bail!("provider endpoint must use http or https");
            }
            let profile = Profile {
                name: id.clone(),
                id: id.clone(),
                provider: kind(&provider)?,
                model,
                base_url: base_url.trim_end_matches('/').to_owned(),
                api_key_ref: api_key_ref.as_deref().map(SecretRef::parse).transpose()?,
                headers: Default::default(),
                pricing: Default::default(),
                timeout_ms: 120_000,
                priority,
                context_window,
                max_output_tokens,
            };
            if let Some(index) = configuration
                .profiles
                .iter()
                .position(|existing| existing.id == id)
            {
                configuration.profiles[index] = profile;
            } else {
                configuration.profiles.push(profile);
            }
            save(&path, &configuration)?;
            println!("saved {id}");
        }
        Command::Complete { id, prompt } => {
            let profile = configuration
                .profiles
                .iter()
                .find(|profile| profile.id == id)
                .cloned()
                .context("profile is not configured; run acedia-llm init or add one")?;
            let pool = Pool::new(Arc::new(HttpTransport::new(Arc::new(
                EnvironmentCredentials,
            ))));
            pool.upsert(profile);
            pool.set_chain("standalone", vec![id.clone()], false);
            let assignment = acedia_llm::Assignment {
                chain_id: "standalone".into(),
                task_id: None,
                intent_id: None,
                session_id: None,
                role: "standalone".into(),
                rotate: false,
            };
            let completion = pool
                .complete(
                    &assignment,
                    &CompletionRequest::text(vec![Message::user(prompt)]),
                )
                .await?;
            println!("{}", completion.content);
            println!(
                "input {}\toutput {}",
                completion.usage.input_tokens, completion.usage.output_tokens
            );
        }
    }
    Ok(())
}
