//! One policy decision point: derive the action from a tool name + args, then
//! run it through the rule table.

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value;

use crate::action::{create_action, Action, Origin, PolicyError};
use crate::command::CommandRules;
use crate::decide::{decide, Verdict};
use crate::grants::GrantFinder;
use crate::policy_config::PolicyDefaults;
use crate::rules::{default_rules, Rule};

pub const DEFAULT_LOCAL_WRITE_ROOT: &str = "yaet-downloads";

#[derive(Clone)]
pub struct PolicyEnv {
    pub home: Option<PathBuf>,
    pub local_write_roots: Vec<PathBuf>,
    pub command_rules: Option<CommandRules>,
    pub policy_defaults: Option<PolicyDefaults>,
    pub policy_acknowledged_risk: bool,
    pub profile_id: Option<String>,
    pub session_id: Option<String>,
    pub tunnel_id: Option<String>,
    pub src_ip: Option<String>,
    pub grant_finder: Option<Arc<dyn GrantFinder>>,
}

impl std::fmt::Debug for PolicyEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyEnv")
            .field("home", &self.home)
            .field("local_write_roots", &self.local_write_roots)
            .field("policy_defaults", &self.policy_defaults)
            .field("policy_acknowledged_risk", &self.policy_acknowledged_risk)
            .field("profile_id", &self.profile_id)
            .field("session_id", &self.session_id)
            .field("tunnel_id", &self.tunnel_id)
            .field("src_ip", &self.src_ip)
            .finish_non_exhaustive()
    }
}

impl Default for PolicyEnv {
    fn default() -> Self {
        let home = dirs::home_dir();
        let roots = home
            .as_ref()
            .map(|h| vec![h.join(DEFAULT_LOCAL_WRITE_ROOT)])
            .unwrap_or_default();
        Self {
            home,
            local_write_roots: roots,
            command_rules: None,
            policy_defaults: None,
            policy_acknowledged_risk: false,
            profile_id: None,
            session_id: None,
            tunnel_id: None,
            src_ip: None,
            grant_finder: None,
        }
    }
}

impl PolicyEnv {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_home(home: impl Into<PathBuf>) -> Self {
        let home = home.into();
        let roots = vec![home.join(DEFAULT_LOCAL_WRITE_ROOT)];
        Self {
            home: Some(home),
            local_write_roots: roots,
            ..Self::default()
        }
    }

    pub fn with_local_write_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.local_write_roots = roots;
        self
    }

    pub fn with_command_rules(mut self, rules: CommandRules) -> Self {
        self.command_rules = Some(rules);
        self
    }

    pub fn with_grant_finder(mut self, finder: Arc<dyn GrantFinder>) -> Self {
        self.grant_finder = Some(finder);
        self
    }
}

/// Kept as a function for parity with v1 call sites.
pub fn create_policy_env() -> PolicyEnv {
    PolicyEnv::default()
}

#[derive(Debug, Clone)]
pub struct PolicyCheck {
    pub action: Action,
    pub verdict: Verdict,
}

pub fn check_policy(
    tool: &str,
    args: &Value,
    origin: &Origin,
    rules: Option<&[Rule]>,
    env: Option<&PolicyEnv>,
) -> Result<PolicyCheck, PolicyError> {
    let action = create_action(tool, args, Some(origin))?;
    let default_env = PolicyEnv::default();
    let env = env.unwrap_or(&default_env);
    let default_rules = default_rules();
    let rules = rules.map(|r| r.to_vec()).unwrap_or(default_rules);
    let verdict = decide(&action, &rules, env);
    Ok(PolicyCheck { action, verdict })
}
