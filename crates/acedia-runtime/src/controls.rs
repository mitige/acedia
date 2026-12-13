#![forbid(unsafe_code)]

use super::{AppRuntime, RuntimeError, WORKSPACE_ID};
use acedia_core::{Id, Task, TaskPhase, TaskReview};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskControl {
    Start,
    Pause,
    Resume,
    /// a settled task returns to ready so the engine can work on a goal
    /// that was added after it settled.
    Reopen,
}

impl TaskControl {
    pub fn available(self, task: &Task) -> bool {
        match self {
            Self::Pause => matches!(task.phase, TaskPhase::Ready | TaskPhase::Running),
            Self::Start | Self::Resume => {
                task.authorized
                    && !task.scope.is_empty()
                    && matches!(
                        (self, task.phase),
                        (Self::Start, TaskPhase::Ready) | (Self::Resume, TaskPhase::Paused)
                    )
            }
            // a settled task needs an open goal to work on and enough budget
            // left to start a worker. otherwise it would settle again at once.
            Self::Reopen => {
                task.authorized
                    && !task.scope.is_empty()
                    && matches!(task.phase, TaskPhase::Done | TaskPhase::Timeout)
                    && task.budget.can_start_worker(
                        task.intent_budget.max_tokens,
                        task.intent_budget.max_turns,
                    )
            }
        }
    }

    /// whether a settled task has a goal that is still open.
    pub fn open_goal(workspace: &acedia_core::Workspace, task: Id) -> bool {
        workspace.nodes.values().any(|node| {
            node.task_id == task
                && node.kind == acedia_core::NodeKind::Goal
                && node.status == acedia_core::NodeStatus::Open
        })
    }
}

impl AppRuntime {
    pub fn start(&self, id: Id) -> Result<(), RuntimeError> {
        self.control(id, TaskControl::Start, None)
    }

    pub fn pause(&self, id: Id) -> Result<(), RuntimeError> {
        self.control(id, TaskControl::Pause, None)
    }

    pub fn resume(&self, id: Id) -> Result<(), RuntimeError> {
        self.control(id, TaskControl::Resume, None)
    }

    pub fn control_reviewed(
        &self,
        review: TaskReview,
        action: TaskControl,
    ) -> Result<(), RuntimeError> {
        self.control(review.target.id, action, Some(review))
    }

    fn control(
        &self,
        id: Id,
        action: TaskControl,
        review: Option<TaskReview>,
    ) -> Result<(), RuntimeError> {
        let mut current = self.workspace.write();
        if review.is_some() && current.task_review(id) != review {
            return Err(RuntimeError::SelectionChanged);
        }
        let task = current
            .tasks
            .get(&id)
            .filter(|t| t.id == id)
            .ok_or_else(|| RuntimeError::Message(format!("unknown task {id}")))?;
        if !action.available(task) {
            return Err(RuntimeError::Message(match action {
                TaskControl::Pause => format!("a {} task cannot be paused", task.phase.label()),
                TaskControl::Start => {
                    "only an authorized, scoped, ready task can be started".into()
                }
                TaskControl::Resume => {
                    "only an authorized, scoped, paused task can be resumed".into()
                }
                TaskControl::Reopen => "only an authorized, scoped, done or timeout task with budget left can be reopened".into(),
            }));
        }
        if action == TaskControl::Reopen {
            // a hold from receipt recovery still needs review first.
            if self.database.activity_hold(id)?.is_some() {
                return Err(acedia_core::StoreError::ActivityHold.into());
            }
            if !TaskControl::open_goal(&current, id) {
                return Err(RuntimeError::Message(
                    "add a goal to this task before reopening it".into(),
                ));
            }
            let task = current.tasks.get_mut(&id).expect("validated task");
            let settled = task.end_reason.clone().unwrap_or_default();
            task.phase = TaskPhase::Ready;
            task.end_reason = None;
            task.updated_at = acedia_core::now();
            current.activity(
                Some(id),
                "operator",
                "task_reopened",
                &format!("ready again after: {settled}"),
            );
            let saved = {
                let mut revision = self.revision.lock();
                self.database
                    .save_workspace_at(
                        WORKSPACE_ID,
                        &current,
                        *revision,
                        "operator",
                        "task_reopened",
                    )
                    .map(|next| *revision = next)
            };
            drop(current);
            return saved.map_err(RuntimeError::from);
        }
        if action == TaskControl::Pause {
            // Stop locally even on storage failure. Never release the writer
            // between pausing and saving: a resume could otherwise race ahead
            // of the pause audit and persist a running task as paused.
            self.access.clear_scope(id);
            let task = current.tasks.get_mut(&id).expect("validated task");
            task.phase = TaskPhase::Paused;
            task.updated_at = acedia_core::now();
            current.activity(Some(id), "operator", "task_paused", "pause requested");
            let saved = {
                let mut revision = self.revision.lock();
                self.database
                    .save_workspace_at(WORKSPACE_ID, &current, *revision, "operator", "task_paused")
                    .map(|next| *revision = next)
            };
            drop(current);
            self.refresh_proxy_scopes();
            return saved.map_err(RuntimeError::PauseNotSaved);
        }
        if current
            .companies
            .get(&task.company_id)
            .is_none_or(|c| c.id != task.company_id)
        {
            return Err(RuntimeError::SelectionChanged);
        }
        let mut candidate = current.clone();
        let task = candidate.tasks.get_mut(&id).expect("validated task");
        task.phase = TaskPhase::Running;
        task.updated_at = acedia_core::now();
        let resume = action == TaskControl::Resume;
        let (event, detail) = if resume {
            ("task_resumed", "execution continues")
        } else {
            ("task_started", "execution begins")
        };
        candidate.activity(Some(id), "operator", event, detail);
        {
            let mut revision = self.revision.lock();
            if resume {
                let mut holds = self.observed_holds.lock();
                *revision = self.database.resume_workspace_at(
                    WORKSPACE_ID,
                    &candidate,
                    *revision,
                    id,
                    holds.get(&id).copied(),
                )?;
                holds.remove(&id);
            } else {
                *revision = self.database.save_workspace_at(
                    WORKSPACE_ID,
                    &candidate,
                    *revision,
                    "operator",
                    event,
                )?;
            }
            *current = candidate;
        }
        drop(current);
        self.engine.wake(id);
        self.refresh_proxy_scopes();
        // a task that runs on its own gets its proxy credentials here, not
        // when a person asks for the proxy address.
        self.ensure_proxy_tokens([id]);
        Ok(())
    }
}
