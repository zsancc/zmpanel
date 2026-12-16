use std::sync::{Arc, RwLock};
use zmpanel_core::{PanelConfig, SystemSnapshot};

use crate::acme::AcmeJobs;
use crate::auth::LoginRateLimiter;
use crate::cluster::{ClusterHub, ClusterLinkManager};
use crate::db::Database;
use crate::panel_tls::PanelTlsState;
use crate::security::SecurityRuntime;
use crate::websites::ProcessSupervisor;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<RwLock<PanelConfig>>,
    pub db: Arc<Database>,
    pub limiter: Arc<LoginRateLimiter>,
    pub latest_snapshot: Arc<RwLock<Option<SystemSnapshot>>>,
    pub supervisor: Arc<ProcessSupervisor>,
    pub cluster: Arc<ClusterHub>,
    pub link: Arc<ClusterLinkManager>,
    pub tls: PanelTlsState,
    pub security_rt: Arc<SecurityRuntime>,
    pub operations: Arc<crate::routes::operations::Operations>,
    pub running_jobs: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    pub acme_jobs: Arc<AcmeJobs>,
}

impl AppState {
    pub fn new(config: PanelConfig, db: Database) -> Self {
        Self::from_shared(config, Arc::new(db))
    }

    pub fn from_shared(config: PanelConfig, db_arc: Arc<Database>) -> Self {
        let data_dir = config.data_dir.clone();
        let tls = PanelTlsState::new();
        tls.bootstrap_from_db(&db_arc, &data_dir);
        Self {
            config: Arc::new(RwLock::new(config)),
            db: db_arc,
            limiter: Arc::new(LoginRateLimiter::default()),
            latest_snapshot: Arc::new(RwLock::new(None)),
            supervisor: ProcessSupervisor::new(),
            cluster: ClusterHub::new(),
            link: ClusterLinkManager::new(),
            tls,
            security_rt: SecurityRuntime::new(),
            operations: Default::default(),
            running_jobs: Default::default(),
            acme_jobs: AcmeJobs::new(),
        }
    }

    pub fn current_entry(&self) -> String {
        self.config
            .read()
            .expect("config lock poisoned")
            .normalized_entry()
    }

    pub fn update_entry(&self, new_entry: String) {
        let mut cfg = self.config.write().expect("config lock poisoned");
        cfg.security_entry = new_entry;
    }

    pub fn config_snapshot(&self) -> PanelConfig {
        self.config.read().expect("config lock poisoned").clone()
    }
}
