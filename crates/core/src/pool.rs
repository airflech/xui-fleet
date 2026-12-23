//! One SSH connection for several reads in a row. Logging in takes 0.5–1 s, longer than most of what the page asks.
//!
//! Only the main server's connection is kept (others are needed rarely, and may go through it), for a short while after its
//! last use. Before it is used again the server has to answer on it: a computer that slept or changed its network gets a new
//! one instead of an error.
use crate::{
    config::SshConfig,
    ssh::{Connect, Output, Shell, Target, Tunnel},
    util::now,
};
use anyhow::Result;
use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
    time::Duration,
};

/// Seconds a connection waits for the next request: the page refreshes every 45 s.
const KEEP: f64 = 100.0;

/// Everything that makes it the same login: a changed password, address or host key means a new connection.
#[derive(PartialEq)]
struct Login {
    name: String,
    host: String,
    cfg: SshConfig,
    key: Option<String>,
}

impl Login {
    fn of(t: &Target) -> Self {
        Self {
            name: t.name.clone(),
            host: t.host.clone(),
            cfg: t.cfg.clone(),
            key: t.state.text(&t.name, "ssh_host_key"),
        }
    }
}

struct Kept {
    login: Login,
    shell: Arc<dyn Shell>,
    used: f64,
}

type Pool = Arc<Mutex<Vec<Kept>>>;

fn lock(pool: &Pool) -> MutexGuard<'_, Vec<Kept>> {
    pool.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A kept connection in use.
struct Shared {
    shell: Arc<dyn Shell>,
    pool: Pool,
}

impl Shell for Shared {
    fn name(&self) -> &str {
        self.shell.name()
    }

    fn exec(&self, script: &str, silence: u64) -> Result<Output> {
        self.shell.exec(script, silence)
    }

    fn forward(&self, remote_port: u16) -> Result<Tunnel> {
        self.shell.forward(remote_port)
    }

    fn alive(&self) -> bool {
        self.shell.alive()
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        if let Some(k) = lock(&self.pool)
            .iter_mut()
            .find(|k| Arc::ptr_eq(&k.shell, &self.shell))
        {
            k.used = now();
        }
    }
}

/// `connect` that gives the main server's connection again while it is fresh and answers.
pub fn keep(connect: Connect) -> Connect {
    let pool = Pool::default();
    Arc::new(move |t| {
        if t.jump.is_some() {
            return connect(t);
        }
        let shared = |shell| {
            Box::new(Shared {
                shell,
                pool: pool.clone(),
            })
        };
        let login = Login::of(t);
        let known = lock(&pool)
            .iter()
            .find(|k| k.login == login && now() - k.used < KEEP)
            .map(|k| k.shell.clone());
        if let Some(shell) = known {
            if shell.alive() {
                return Ok(shared(shell));
            }
        }
        let shell: Arc<dyn Shell> = Arc::from(connect(t)?);
        let login = Login::of(t); // the first connection has just remembered the host key
        {
            let mut all = lock(&pool);
            all.retain(|k| k.login.name != login.name);
            all.push(Kept {
                login,
                shell: shell.clone(),
                used: now(),
            });
        }
        close_when_idle(&pool, &shell);
        Ok(shared(shell))
    })
}

/// Nobody asks any more (the window is closed): the server should not hold a session for nothing.
fn close_when_idle(pool: &Pool, shell: &Arc<dyn Shell>) {
    let (pool, shell) = (pool.clone(), Arc::downgrade(shell));
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(20));
        let Some(shell) = shell.upgrade() else {
            break; // replaced by a newer one
        };
        let mut all = lock(&pool);
        let Some(at) = all.iter().position(|k| Arc::ptr_eq(&k.shell, &shell)) else {
            break;
        };
        // two owners, the pool and this check: nobody is using it
        if now() - all[at].used >= KEEP && Arc::strong_count(&shell) <= 2 {
            all.remove(at);
            break;
        }
    });
}
