#![forbid(unsafe_code)]

use crate::state::{AppState, ModelView, UiOp};
use crate::tokens::{FONT_LABEL, FONT_MONO, Theme};
use crate::view::{UiHostState, action, body_text, chip, hairline, queued_chip};
use acedia_llm::{Profile, ProviderKind, ReasoningEffort};
use acedia_runtime::{AppRuntime, profiles::desktop_profile_with_secret};
use rune::{El, TextEdit, col, row, text, text_input};

const UNAVAILABLE: &str = "local storage unavailable; reopen the desktop to manage profiles";

/// a cooling-off window in seconds and minutes, for one line of text.
fn remaining(milliseconds: i64) -> String {
    let seconds = (milliseconds + 999) / 1000;
    match seconds {
        0..=59 => format!("{seconds}s"),
        _ => format!("{}m", (seconds + 59) / 60),
    }
}

#[derive(Clone, Default)]
pub(crate) struct ProfileForm {
    pub open: bool,
    provider: Option<ProviderKind>,
    effort: Option<ReasoningEffort>,
    /// id, model, base url, api key / ref, priority, input context window, max output tokens.
    fields: [TextEdit; 7],
    pending: Option<(Profile, Option<String>)>,
    /// the saved profile an open form is replacing, when it is an edit.
    editing: Option<Profile>,
    pub notice: Option<&'static str>,
}

impl std::fmt::Debug for ProfileForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileForm")
            .field("open", &self.open)
            .finish_non_exhaustive()
    }
}

impl ProfileForm {
    pub fn start(&mut self) {
        *self = Self {
            open: true,
            ..Default::default()
        };
        self.fields[3].set_secure(true);
    }

    pub fn editing(&self) -> bool {
        self.open && self.fields.iter().any(|edit| edit.focused)
    }

    /// opens the form on a saved profile. the id is kept, because tasks name
    /// a profile by it, and the key field shows the stored reference (masked).
    pub fn edit(&mut self, profile: &Profile) {
        self.start();
        self.editing = Some(profile.clone());
        self.provider = Some(profile.provider);
        self.effort = profile.reasoning_effort;
        self.fields[0].text = profile.id.clone();
        self.fields[1].text = profile.model.clone();
        self.fields[2].text = profile.base_url.clone();
        self.fields[3].text = match &profile.api_key_ref {
            Some(acedia_llm::SecretRef::Environment(name)) => format!("env:{name}"),
            Some(acedia_llm::SecretRef::Vault(name)) => format!("vault:{name}"),
            None => String::new(),
        };
        self.fields[4].text = if profile.priority != 0 {
            profile.priority.to_string()
        } else {
            String::new()
        };
        self.fields[5].text = profile
            .context_window
            .map(|window| window.to_string())
            .unwrap_or_default();
        self.fields[6].text = profile
            .max_output_tokens
            .map(|tokens| tokens.to_string())
            .unwrap_or_default();
    }

    pub fn is_editing(&self) -> bool {
        self.editing.is_some()
    }

    /// the text of one field, for checks that read what the form shows.
    #[cfg(test)]
    pub(crate) fn value(&self, index: usize) -> &str {
        self.fields[index].text.as_str()
    }

    /// empties one field, as selecting its text and deleting it would.
    #[cfg(test)]
    pub(crate) fn clear(&mut self, index: usize) {
        self.fields[index].text.clear();
    }

    fn provider(&self) -> ProviderKind {
        self.provider.unwrap_or(ProviderKind::OpenAi)
    }

    fn profile(&self) -> Result<(Profile, Option<String>), &'static str> {
        let [id, model, base, credential, priority, window, output] = &self.fields;
        let (mut profile, secret) = desktop_profile_with_secret(
            &id.text,
            self.provider(),
            &model.text,
            &base.text,
            &credential.text,
        )?;
        // an empty field selects the default. anything else must be a number.
        profile.priority = if priority.text.trim().is_empty() {
            0
        } else {
            priority
                .text
                .trim()
                .parse::<i32>()
                .map_err(|_| "priority must be a whole number")?
        };
        profile.context_window = if window.text.trim().is_empty() {
            None
        } else {
            Some(
                window
                    .text
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|tokens| *tokens > 0)
                    .ok_or("input context window must be a whole number of tokens")?,
            )
        };
        profile.max_output_tokens = if output.text.trim().is_empty() {
            None
        } else {
            Some(
                output
                    .text
                    .trim()
                    .parse::<u32>()
                    .ok()
                    .filter(|tokens| *tokens > 0)
                    .ok_or("output token limit must be a whole number of tokens")?,
            )
        };
        if let (Some(win), Some(out)) = (profile.context_window, profile.max_output_tokens)
            && u64::from(out) > win
        {
            return Err("output token limit cannot exceed the input context window");
        }
        profile.reasoning_effort = self.effort;
        Ok((profile, secret))
    }
}

impl AppState {
    pub(crate) fn refresh_models(&mut self, runtime: &AppRuntime) {
        // the judge is read with the profiles: the panel marks which of them it is.
        self.judge = runtime.judge();
        // the decisions on tool calls and the results of commands follow the
        // work of the engine.
        self.decisions = runtime.decisions(50);
        self.attributions = runtime.attributions();
        let pool = runtime.pool();
        let records = pool.records();
        self.saved_profiles = pool.profiles();
        self.models = self
            .saved_profiles
            .clone()
            .into_iter()
            .map(|profile| {
                let mut view = ModelView {
                    priority: profile.priority,
                    context_window: profile.context_window,
                    max_output_tokens: profile.max_output_tokens,
                    reasoning_effort: profile.reasoning_effort,
                    context_calls: 0,
                    context_bytes: 0,
                    cache_read_percent: 0,
                    id: profile.id,
                    provider: profile.provider.label().into(),
                    model: profile.model,
                    health: "not tested".into(),
                    cooldown_ms: 0,
                    calls: 0,
                    input_tokens: 0,
                    output_tokens: 0,
                };
                for call in records.iter().filter(|call| call.profile_id == view.id) {
                    view.calls += 1;
                    view.input_tokens = view.input_tokens.saturating_add(call.usage.input_tokens);
                    view.output_tokens =
                        view.output_tokens.saturating_add(call.usage.output_tokens);
                }
                // what a call to this profile carried, by size only.
                let mut carried = acedia_llm::ContextTotals::default();
                for sample in pool
                    .context_samples()
                    .iter()
                    .filter(|sample| sample.profile_id == view.id)
                {
                    carried.add(sample);
                }
                view.context_calls = carried.calls;
                // the mean size of one call. with no call there is no mean.
                let sent = carried.system_static_bytes
                    + carried.system_dynamic_bytes
                    + carried.tools_bytes
                    + carried.messages_bytes;
                if let Some(mean) = sent.checked_div(carried.calls) {
                    view.context_bytes = mean;
                    view.cache_read_percent = (carried.cache_read_ratio() * 100.0).round() as u64;
                }
                // the breaker state counts even before a call in this session:
                // it may have been restored from an earlier one.
                let health = pool.health(&view.id);
                if view.calls > 0 || health.trips > 0 || health.failures > 0 {
                    view.cooldown_ms = health.remaining_ms(acedia_llm::now_unix_ms());
                    view.health = if view.cooldown_ms > 0 {
                        format!("cooldown, {} left", remaining(view.cooldown_ms))
                    } else {
                        health.label(acedia_llm::now_unix_ms()).to_owned()
                    };
                }
                view
            })
            .collect();
    }

    pub(crate) fn check_models(&mut self, runtime: Option<&AppRuntime>) {
        self.profile_form.notice = Some(match runtime {
            Some(app) => {
                self.refresh_models(app);
                match app.check_desktop_profiles() {
                    Ok(()) => "saved settings match this session. no connection or key tested.",
                    Err(reason) => reason,
                }
            }
            None => UNAVAILABLE,
        });
    }

    fn queue_profile(&mut self) {
        let form = &mut self.profile_form;
        if !form.open || form.pending.is_some() {
            return;
        }
        match form.profile() {
            Ok(pending) => {
                form.pending = Some(pending);
                self.pending_ops.push(UiOp::SaveProfile);
            }
            Err(reason) => form.notice = Some(reason),
        }
    }

    pub(crate) fn cancel_profile(&mut self) {
        self.profile_form = ProfileForm::default();
        self.pending_ops
            .retain(|op| !matches!(op, UiOp::SaveProfile));
    }

    pub(crate) fn save_profile(&mut self, runtime: Option<&AppRuntime>) {
        let form = &mut self.profile_form;
        let Some((profile, secret)) = form.pending.take() else {
            return;
        };
        if !form.open || form.profile().as_ref() != Ok(&(profile.clone(), secret.clone())) {
            form.notice = Some("settings changed; review and save again");
            return;
        }
        let Some(runtime) = runtime else {
            form.notice = Some(UNAVAILABLE);
            return;
        };
        // an open edit replaces the profile it was opened on. anything else
        // adds one, and never replaces a profile that appeared since.
        let editing = form.editing.take();
        let saved = match &editing {
            Some(previous) => {
                runtime.edit_desktop_profile_with_key(previous, profile, secret.as_deref())
            }
            None => runtime.add_desktop_profile_with_key(profile, secret.as_deref()),
        };
        if let Err(reason) = saved {
            form.editing = editing;
            form.notice = Some(reason);
            return;
        }
        self.cancel_profile();
        self.refresh_models(runtime);
        self.profile_form.notice = Some(if editing.is_some() {
            "profile changed locally. task assignments are unchanged."
        } else {
            "profile saved locally. task assignments are unchanged."
        });
    }

    /// removes a saved profile. one that a task names stays.
    pub(crate) fn remove_profile(&mut self, runtime: Option<&AppRuntime>, id: &str) {
        let Some(runtime) = runtime else {
            self.profile_form.notice = Some(UNAVAILABLE);
            return;
        };
        let Some(profile) = runtime
            .pool()
            .profiles()
            .into_iter()
            .find(|profile| profile.id.eq_ignore_ascii_case(id))
        else {
            self.profile_form.notice = Some("the profile is already gone");
            return;
        };
        match runtime.remove_desktop_profile(&profile) {
            Ok(()) => {
                if self
                    .profile_form
                    .editing
                    .as_ref()
                    .is_some_and(|open| open.id == profile.id)
                {
                    self.cancel_profile();
                }
                self.refresh_models(runtime);
                self.profile_form.notice = Some("profile removed locally.");
            }
            Err(reason) => self.profile_form.notice = Some(reason),
        }
    }

    /// names the profile that judges a command that no rule decides, or
    /// removes it. a judge shares no chain with the work.
    pub(crate) fn set_judge(&mut self, runtime: Option<&AppRuntime>, profile: Option<String>) {
        let Some(runtime) = runtime else {
            self.profile_form.notice = Some(UNAVAILABLE);
            return;
        };
        self.judge_confirm = None;
        match runtime.set_judge(profile) {
            Ok(()) => {
                self.refresh_models(runtime);
                self.profile_form.notice = Some(
                    "the judge is named. a command no rule decides is judged before an operator is asked.",
                );
            }
            Err(_) => {
                self.profile_form.notice =
                    Some("the judge was not named. it must be a profile that was saved.");
            }
        }
    }

    /// queues a new model chain for the selected task with the review it was
    /// read from, so a later selection change cannot retarget it.
    pub(crate) fn queue_chain(&mut self, profile_ids: Vec<String>, rotate: bool) {
        if let Some(review) = self
            .selected_task
            .and_then(|id| self.project.task_review(id))
        {
            self.pending_ops.push(UiOp::BindModels {
                review,
                profile_ids,
                rotate,
            });
        }
    }
}

pub(crate) fn controls<S: UiHostState>(state: &AppState, theme: Theme) -> El {
    let form = &state.profile_form;
    let mut content = col().w_full().gap(9.0);
    if form.open {
        let mut providers = row().w_full().gap(5.0).flex_wrap();
        for (key, label, provider) in [
            ("profile-chat", "openai chat", ProviderKind::OpenAi),
            (
                "profile-responses",
                "openai responses",
                ProviderKind::OpenAiResponses,
            ),
            ("profile-anthropic", "anthropic", ProviderKind::Anthropic),
            ("profile-ollama", "ollama", ProviderKind::Ollama),
        ] {
            providers = providers.child(action::<S>(
                chip(key, label, form.provider() == provider, theme),
                move |state| {
                    state.profile_form.provider = Some(provider);
                    state.profile_form.notice = None;
                },
            ));
        }
        content = content.child(providers);
        let base_hint = match form.provider() {
            ProviderKind::Ollama => "http://127.0.0.1:11434",
            ProviderKind::Anthropic => "https://provider.example",
            _ => "https://provider.example/v1",
        };
        let field_box =
            |index: usize, key: &'static str, label: &'static str, hint: &str, secure: bool| {
                let edit = &form.fields[index];
                let field = text_input(edit, FONT_MONO)
                    .single_line()
                    .key(key)
                    .label(label)
                    .w_full()
                    .h(32.0)
                    .px(8.0)
                    .py(8.0)
                    .radius(5.0)
                    .fill(theme.alt)
                    .border(
                        1.0,
                        if edit.focused {
                            theme.focus
                        } else {
                            theme.border
                        },
                    )
                    .color(theme.ink)
                    .placeholder(hint, theme.secondary)
                    .on_edit(move |s: &mut S| &mut s.ui_mut().profile_form.fields[index]);
                col()
                    .w_full()
                    .gap(3.0)
                    .child(text(label).font(FONT_LABEL).color(theme.secondary))
                    .child(if secure { field.secure() } else { field })
            };
        for (index, (key, label, hint, secure)) in [
            ("profile-id", "profile id", "unique lowercase id", false),
            ("profile-model", "model", "exact model id", false),
            ("profile-base", "base url", base_hint, false),
            (
                "profile-key",
                "api key or env:name (optional)",
                "paste api key or env:name",
                true,
            ),
            (
                "profile-priority",
                "priority (optional)",
                "higher is tried first after the head",
                false,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            content = content.child(field_box(index, key, label, hint, secure));
        }
        // input and output token context limits side by side to keep the form compact.
        content = content.child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    field_box(
                        5,
                        "profile-window",
                        "input context (tokens)",
                        "e.g. 128000",
                        false,
                    )
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    field_box(
                        6,
                        "profile-output-tokens",
                        "output limit (tokens)",
                        "e.g. 16384",
                        false,
                    )
                    .grow(1.0)
                    .min_w(0.0),
                ),
        );
        let mut efforts = row().w_full().gap(5.0).flex_wrap().child(action::<S>(
            chip(
                "profile-effort-default",
                "default",
                form.effort.is_none(),
                theme,
            ),
            |state| {
                state.profile_form.effort = None;
                state.profile_form.notice = None;
            },
        ));
        for (key, effort) in [
            ("profile-effort-low", ReasoningEffort::Low),
            ("profile-effort-medium", ReasoningEffort::Medium),
            ("profile-effort-high", ReasoningEffort::High),
            ("profile-effort-extra-high", ReasoningEffort::ExtraHigh),
            ("profile-effort-max", ReasoningEffort::Max),
        ] {
            efforts = efforts.child(action::<S>(
                chip(key, effort.label(), form.effort == Some(effort), theme),
                move |state| {
                    state.profile_form.effort = Some(effort);
                    state.profile_form.notice = None;
                },
            ));
        }
        content = content.child(
            col()
                .w_full()
                .gap(4.0)
                .child(
                    text("effort (optional)")
                        .font(FONT_LABEL)
                        .color(theme.secondary),
                )
                .child(efforts),
        );
        content = content
            .child(body_text(
                "api keys are sealed locally in aes-256-gcm (or use env:name). saving does not contact the provider.",
                theme,
            ))
            .child(
                row()
                    .gap(5.0)
                    .flex_wrap()
                    .child(action::<S>(
                        chip(
                            "profile-save",
                            if form.is_editing() {
                                "save changes"
                            } else {
                                "save profile"
                            },
                            true,
                            theme,
                        ),
                        AppState::queue_profile,
                    ))
                    .child(action::<S>(
                        chip("profile-cancel", "cancel", false, theme),
                        AppState::cancel_profile,
                    )),
            );
    } else {
        content = content.child(
            row()
                .gap(5.0)
                .flex_wrap()
                .child(action::<S>(
                    chip("models-add", "add profile", false, theme),
                    |state| state.profile_form.start(),
                ))
                .child(queued_chip::<S>(
                    "models-check",
                    "check settings offline",
                    theme,
                    Some(UiOp::CheckModels),
                )),
        );
    }
    if let Some(message) = form.notice {
        content = content.child(body_text(message, theme));
    }
    content.child(hairline(theme))
}
