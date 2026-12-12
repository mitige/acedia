#![forbid(unsafe_code)]
//! autonomous roles, shared worker memory, managed tools and durable planning state.

pub mod engine;
pub mod memory;
pub mod prompts;
pub mod runtime;
pub mod schemas;
pub mod tools;

pub use engine::{AgentEngine, EngineError, EngineEvent};
pub use memory::{MemoryBook, MemoryEntry};
pub use runtime::{
    IMPLEMENTED_TOOLS, OPTIONAL_TOOLS, ToolContext, ToolError, ToolLimits, ToolResult, ToolRuntime,
};
pub use tools::{AgentRole, Tool, ToolCatalog};
