#![forbid(unsafe_code)]
//! the background engine of an unattended desktop. it steps every running
//! task on its own thread until the operator stops it. two rules keep an
//! unattended loop from spending without end: a task that repeats a round
//! without new work is left alone, and so is one whose steps keep failing.
//! the operator is told why in both cases.

use super::AppRuntime;
use acedia_agent::engine::ChatTurn;
use acedia_core::Id;
use acedia_core::model::{NodeKind, NodeStatus, TaskPhase, TaskTarget, Workspace};
use parking_lot::Mutex;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

/// rounds without a new node before a task is left alone.
const IDLE_ROUNDS: u32 = 3;
/// failed steps before a task is left alone.
const ERROR_ROUNDS: u32 = 3;
const TICK: Duration = Duration::from_millis(400);
const IDLE_TICK: Duration = Duration::from_millis(1500);

/// what a step can change that counts as progress: new nodes, findings or
/// hypotheses, or an intent that moved to a claimed or finished state.
type Fingerprint = (usize, usize, usize, usize);

fn fingerprint(workspace: &Workspace, task: Id) -> Fingerprint {
    (
        workspace
            .nodes
            .values()
            .filter(|node| node.task_id == task)
            .count(),
        workspace
            .findings
            .values()
            .filter(|finding| finding.task_id == task)
            .count(),
        workspace
            .hypotheses
            .values()
            .filter(|hypothesis| hypothesis.task_id == task)
            .count(),
        workspace
            .nodes
            .values()
            .filter(|node| {
                node.task_id == task
                    && node.kind == NodeKind::Intent
                    && matches!(
                        node.status,
                        NodeStatus::Claimed
                            | NodeStatus::Done
                            | NodeStatus::Failed
                            | NodeStatus::Waiting
                    )
            })
            .count(),
    )
}

fn running(workspace: &Workspace) -> Vec<(Id, String)> {
    workspace
        .tasks
        .values()
        .filter(|task| task.phase == TaskPhase::Running)
        .map(|task| (task.id, task.title.clone()))
        .collect()
}

/// a message the operator sent to the main agent of a task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatRequest {
    /// the caller's handle for the answer.
    pub nonce: u64,
    pub target: TaskTarget,
    pub text: String,
}

/// the answer to one conversation request, with the caller's handle.
#[derive(Clone, Debug)]
pub struct ChatReply {
    pub nonce: u64,
    pub task: Id,
    pub result: Result<ChatTurn, String>,
}

/// how many conversation requests one loop tick answers.
const CHAT_PER_TICK: usize = 4;

pub struct EngineLoop {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    note: Arc<Mutex<Option<String>>>,
    generation: Arc<AtomicU64>,
    inbox: Arc<Mutex<VecDeque<ChatRequest>>>,
    outbox: Arc<Mutex<Vec<ChatReply>>>,
}

impl EngineLoop {
    /// starts stepping the running tasks. `previous` is a loop that was
    /// asked to stop: the new thread waits for its last step, so two steps
    /// never overlap. the caller is never blocked by either.
    pub fn start(runtime: AppRuntime, previous: Option<std::thread::JoinHandle<()>>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let note = Arc::new(Mutex::new(None));
        let generation = Arc::new(AtomicU64::new(0));
        let inbox = Arc::new(Mutex::new(VecDeque::new()));
        let outbox = Arc::new(Mutex::new(Vec::new()));
        let thread = std::thread::Builder::new()
            .name("acedia-engine".into())
            .spawn({
                let stop = Arc::clone(&stop);
                let note = Arc::clone(&note);
                let generation = Arc::clone(&generation);
                let inbox = Arc::clone(&inbox);
                let outbox = Arc::clone(&outbox);
                move || {
                    if let Some(previous) = previous {
                        let _ = previous.join();
                    }
                    run(runtime, stop, note, generation, inbox, outbox);
                }
            });
        if thread.is_err() {
            *note.lock() = Some("the engine thread could not be started".into());
        }
        Self {
            stop,
            thread: thread.ok(),
            note,
            generation,
            inbox,
            outbox,
        }
    }

    /// asks the loop to stop after its current step. the caller is not
    /// blocked: a step may be waiting on a model response.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    /// increases after every step the loop attempted.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// why the loop left a task alone, when it did.
    /// queues one conversation request for the loop's thread, so the caller
    /// never waits on a model call. `false` when the loop is stopping.
    pub fn submit_chat(&self, request: ChatRequest) -> bool {
        if self.stop.load(Ordering::Relaxed) {
            return false;
        }
        self.inbox.lock().push_back(request);
        true
    }

    /// the conversation answers finished so far, oldest first.
    pub fn take_chat_replies(&self) -> Vec<ChatReply> {
        std::mem::take(&mut *self.outbox.lock())
    }

    pub fn note(&self) -> Option<String> {
        self.note.lock().clone()
    }

    /// stops this loop and hands its last step to a replacement loop.
    pub fn into_handoff(mut self) -> Option<std::thread::JoinHandle<()>> {
        self.stop();
        self.thread.take()
    }
}

impl Drop for EngineLoop {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(
    runtime: AppRuntime,
    stop: Arc<AtomicBool>,
    note: Arc<Mutex<Option<String>>>,
    generation: Arc<AtomicU64>,
    inbox: Arc<Mutex<VecDeque<ChatRequest>>>,
    outbox: Arc<Mutex<Vec<ChatReply>>>,
) {
    let Ok(reactor) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        *note.lock() = Some("the engine could not start an async runtime".into());
        return;
    };
    reactor.block_on(async move {
        // per task: the count, and for a stalled task the state it must see
        // change before it is stepped again.
        let mut idle: BTreeMap<Id, (u32, Option<Fingerprint>)> = BTreeMap::new();
        let mut failing: BTreeMap<Id, (u32, Option<Fingerprint>)> = BTreeMap::new();
        let view = |task: Id| {
            let workspace = runtime.workspace.read();
            let title = workspace
                .tasks
                .get(&task)
                .map(|task| task.title.clone())
                .unwrap_or_default();
            (title, fingerprint(&workspace, task))
        };
        loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            // the operator's conversation is answered before any task is
            // stepped, a few at a time so one tick is not held for long.
            // drain what is queued, up to the limit: a fixed range would panic on a
            // shorter queue and take the engine thread with it.
            let requests: Vec<ChatRequest> = {
                let mut queued = inbox.lock();
                queued.drain(..).take(CHAT_PER_TICK).collect()
            };
            for request in requests {
                let result = runtime
                    .chat(request.target, &request.text)
                    .await
                    .map_err(|error| error.to_string());
                outbox.lock().push(ChatReply {
                    nonce: request.nonce,
                    task: request.target.id,
                    result,
                });
                generation.fetch_add(1, Ordering::Relaxed);
            }
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let tasks = running(&runtime.workspace.read());
            let mut stepped = false;
            for (task, title) in tasks {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let (_, before) = view(task);
                // a task that was left alone stays untouched until its graph
                // changes: an operator direction or a decision moves it.
                if idle
                    .get(&task)
                    .or_else(|| failing.get(&task))
                    .is_some_and(|(_, seen)| *seen == Some(before))
                {
                    continue;
                }
                let outcome = runtime.step(task).await;
                generation.fetch_add(1, Ordering::Relaxed);
                stepped = true;
                let (_, after) = view(task);
                match outcome {
                    Ok(_) => {
                        failing.remove(&task);
                        if before == after {
                            let rounds = idle.get(&task).map_or(1, |(rounds, _)| rounds + 1);
                            if rounds >= IDLE_ROUNDS {
                                idle.insert(task, (rounds, Some(after)));
                                *note.lock() = Some(format!(
                                    "{title}: {IDLE_ROUNDS} rounds without new work. add a direction, or stop the engine."
                                ));
                            } else {
                                idle.insert(task, (rounds, None));
                            }
                        } else {
                            idle.remove(&task);
                            *note.lock() = None;
                        }
                    }
                    Err(error) => {
                        idle.remove(&task);
                        let count = failing.get(&task).map_or(1, |(count, _)| count + 1);
                        *note.lock() = Some(format!(
                            "{title}: {error}{}. fix the cause, then stop and run the engine again",
                            if count >= ERROR_ROUNDS {
                                ". the engine left this task alone"
                            } else {
                                ""
                            }
                        ));
                        failing.insert(
                            task,
                            (count, (count >= ERROR_ROUNDS).then_some(after)),
                        );
                    }
                }
            }
            // a queued conversation is answered without waiting for a slow tick.
            let waiting = !inbox.lock().is_empty();
            tokio::time::sleep(if stepped || waiting {
                TICK
            } else {
                IDLE_TICK
            })
            .await;
        }
    });
}
