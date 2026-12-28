//! Named points where unit tests can pause or fail an operation. Compiled to nothing outside
//! `cfg(test)`, so the shipped engine has no such switch.

use crate::error::Result;

#[cfg(not(test))]
#[inline(always)]
pub(crate) fn hit(_point: &str, _scope: &str) -> Result<()> {
    Ok(())
}

#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use testing::{Fault, hit};

#[cfg(test)]
mod testing {
    use super::Result;
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex, PoisonError},
    };

    type Hook = Arc<dyn Fn() -> Result<()> + Send + Sync>;
    static HOOKS: Mutex<Option<HashMap<String, Hook>>> = Mutex::new(None);

    /// Installs a hook for one point and scope until dropped. Scopes keep parallel tests apart.
    #[allow(dead_code)]
    pub(crate) struct Fault(String);

    #[allow(dead_code)]
    impl Fault {
        pub(crate) fn set(
            point: &str,
            scope: &str,
            hook: impl Fn() -> Result<()> + Send + Sync + 'static,
        ) -> Self {
            let key = format!("{point} {scope}");
            let mut hooks = HOOKS.lock().unwrap_or_else(PoisonError::into_inner);
            hooks.get_or_insert_default().insert(key.clone(), Arc::new(hook));
            Self(key)
        }
    }

    impl Drop for Fault {
        fn drop(&mut self) {
            if let Some(h) = HOOKS.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
                h.remove(&self.0);
            }
        }
    }

    pub(crate) fn hit(point: &str, scope: &str) -> Result<()> {
        let hook = HOOKS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|h| h.get(&format!("{point} {scope}")).cloned());
        hook.map_or(Ok(()), |h| h())
    }
}
