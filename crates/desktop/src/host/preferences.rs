use super::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Scope {
    pub(super) origin: String,
    pub(super) id: String,
    pub(super) callback: String,
    pub(super) binding: Option<String>,
    pub(super) policy: Option<String>,
}

impl Scope {
    fn durable(&self) -> bool {
        self.binding.as_ref().is_some_and(|s| !s.is_empty())
            && self.policy.as_ref().is_some_and(|s| !s.is_empty())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Preferences {
    pub(super) scope: Scope,
    pub(super) choices: Choices,
}

impl Choices {
    pub(super) fn selection(&self) -> crate::Access {
        crate::Access {
            sessions: self.dot,
            tasks: self.prompts,
            files: self.files,
            chats: self.chats,
            posts: self.posts,
            wake: self.wake,
        }
    }
    fn update(&mut self, action: &Action) -> bool {
        match action {
            Action::Permission(on) => self.local = *on,
            Action::Dot(on) => self.dot = *on,
            Action::HermesChats(on) => self.chats = *on,
            Action::HermesPosts(on) => self.posts = *on,
            Action::HermesWake(on) => self.wake = *on,
            Action::HermesPrompts(on) => self.prompts = *on,
            Action::Files(on) => self.files = *on,
            _ => return false,
        }
        self.chats &= self.dot;
        self.posts &= self.dot && self.chats;
        self.prompts &= self.dot;
        self.wake &= self.posts && self.prompts;
        self.files &= self.dot || self.local;
        true
    }
}

impl<B: Backend> Host<B> {
    // A failed health/status check must not undo an explicit opt-out.
    pub(super) fn persist_revocation(&mut self, action: &Action) -> Result<(), Fault> {
        if action.is_revocation()
            && let Some(mut saved) = self.io.preferences().cloned()
        {
            saved.choices.update(action);
            // All-off is a saved choice, not a new installation.
            self.io.save_preferences(Some(saved))?;
        }
        Ok(())
    }
}

impl Action {
    fn is_revocation(&self) -> bool {
        matches!(
            self,
            Action::Permission(false)
                | Action::Dot(false)
                | Action::HermesChats(false)
                | Action::HermesPosts(false)
                | Action::HermesWake(false)
                | Action::HermesPrompts(false)
                | Action::Files(false)
        )
    }
}

impl<B: Backend> Host<B> {
    pub(super) fn forget(&mut self) -> Result<(), Fault> {
        if self.io.preferences().is_some() {
            self.io.save_preferences(None)?;
        }
        Ok(())
    }

    pub(super) fn apply_access(
        &mut self,
        action: &Action,
        authorized: bool,
        subscribed: bool,
    ) -> Result<(), Fault> {
        if self.scope.is_none()
            && self.io.preferences().is_none()
            && !matches!(
                action,
                Action::Connect(_) | Action::Permission(true) | Action::Dot(true)
            )
        {
            return Ok(());
        }
        let reg = self.registration.as_ref().ok_or(STOPPED)?;
        let available = authorized && self.io.available();
        let scope = Scope {
            origin: reg.origin.clone(),
            id: reg.id.clone(),
            callback: reg.callback.clone().ok_or(STOPPED)?,
            binding: if available {
                self.io.renewal_binding()?
            } else {
                None
            },
            policy: if available {
                self.io.consent_key()
            } else {
                None
            },
        };
        let same = available && self.scope.as_ref() == Some(&scope);
        let mut wanted = if same {
            Choices {
                local: self.allowed,
                dot: self.dot,
                chats: self.chats,
                posts: self.posts,
                wake: self.wake,
                prompts: self.prompts,
                files: self.files,
            }
        } else {
            Choices::default()
        };
        if let Some(saved) = self.io.preferences() {
            if !available || !scope.durable() || saved.scope != scope || self.io.needs_approval() {
                self.io.invalidate_access()?;
            } else if (same && self.suspended.is_none())
                || (self.scope.is_none()
                    && matches!(action, Action::Enable { .. } | Action::Connect(_)))
            {
                // The live lease reflects readiness, not the owner's full consent.
                // Only an explicit enable can restore an inactive identity.
                wanted = saved.choices;
            }
        }

        if self.scope.is_some() && !same {
            // Do not reuse even a suspended lease for a new policy or destination.
            self.io.access(false, false, &scope)?;
            self.suspended = None;
            self.scope = None;
            self.allowed = false;
            self.dot = false;
            self.chats = false;
            self.posts = false;
            self.wake = false;
            self.prompts = false;
            self.files = false;
            // An action queued against the old scope cannot grant the new one.
            return Ok(());
        } else if same && let Some(previous) = self.suspended.take() {
            wanted = previous;
        }

        if self.scope.is_none()
            && !matches!(action, Action::Connect(_))
            && (self.io.needs_approval()
                || self
                    .io
                    .preferences()
                    .is_some_and(|p| p.scope.policy.is_none()))
        {
            return Ok(());
        }
        // Keep the pinned choices through a renewal gap. Only revocations
        // may mutate them while the subscription is unavailable.
        let explicit = if !subscribed {
            if action.is_revocation() {
                wanted.update(action);
            }
            if scope.binding.is_some() && (wanted.local || wanted.dot) {
                if self.allowed || self.dot {
                    self.io.suspend()?;
                }
                self.suspended = Some(wanted);
            } else if same && !self.allowed && !self.dot {
                self.io.access(false, false, &scope)?;
            }
            wanted = Choices::default();
            false
        } else if let Action::Connect(selection) = action {
            // Apply defaults only to a new connection, never over an opt-out.
            if !available || !scope.durable() {
                return Err(
                    "Couldn’t save access. Check the agent configuration and subscription.",
                );
            }
            if self
                .io
                .preferences()
                .is_none_or(|p| p.scope.policy.is_none())
            {
                self.io
                    .approve_launchers(scope.policy.as_deref().ok_or(STOPPED)?)?;
                let dot = selection.sessions && self.io.sessions_available();
                let chats = dot && selection.chats && self.io.chats_available()?;
                let posts = chats && selection.posts;
                let prompts = dot && selection.tasks && self.io.prompts_available()?;
                wanted = Choices {
                    local: true,
                    dot,
                    chats,
                    posts,
                    prompts,
                    files: selection.files,
                    wake: posts && prompts && selection.wake,
                };
            }
            wanted.local = true;
            true
        } else {
            wanted.update(action)
        };
        let mut next = wanted;
        next.local &= available && subscribed;
        next.dot &= available && subscribed;
        next.chats = next.dot && next.chats && self.io.chats_available()?;
        next.posts = next.chats && next.posts;
        next.prompts = next.dot && next.prompts && self.io.prompts_available()?;
        next.wake &= next.posts && next.prompts;

        let active = next.local || next.dot;
        next.files &= active;
        let changed = next.local != self.allowed || next.dot != self.dot;
        if changed && self.suspended.is_none() {
            self.io.access(next.local, next.dot, &scope)?;
        }
        // Access may have just allocated a new lease with optional switches off.
        if changed || next.files != self.files {
            self.io.set_files(next.files);
        }
        if changed || next.chats != self.chats {
            self.io.set_chats(next.chats);
        }
        if changed || next.posts != self.posts {
            self.io.set_posts(next.posts);
        }
        if changed || next.prompts != self.prompts {
            self.io.set_prompts(next.prompts);
        }
        if changed || next.wake != self.wake {
            self.io.set_wake(next.wake);
        }
        // Keep existing consent across readiness gaps, but never queue an
        // unavailable opt-in to take effect later.
        let accepted = match action {
            Action::HermesChats(true) => next.chats,
            Action::HermesPosts(true) => next.posts,
            Action::HermesPrompts(true) => next.prompts,
            Action::HermesWake(true) => next.wake,
            _ => explicit,
        };
        if accepted {
            let saved =
                (scope.durable() && (active || self.io.preferences().is_some())).then(|| {
                    Preferences {
                        scope: scope.clone(),
                        choices: wanted,
                    }
                });
            if self.io.preferences() != saved.as_ref() {
                self.io.save_preferences(saved)?;
            }
        }
        self.scope = (active || self.suspended.is_some()).then_some(scope);
        self.allowed = next.local;
        self.dot = next.dot;
        self.chats = next.chats;
        self.posts = next.posts;
        self.wake = next.wake;
        self.prompts = next.prompts;
        self.files = next.files;
        Ok(())
    }
}
