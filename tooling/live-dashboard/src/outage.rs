use std::time::Instant;

/// One source of data, logged when it goes and when it comes back rather than
/// at every failed try: `/metrics` alone is tried several times a second.
pub struct Outage {
    what: &'static str,
    since: Option<Instant>,
}

impl Outage {
    pub fn new(what: &'static str) -> Self {
        Self { what, since: None }
    }

    /// Records a failed try; true if the last one worked.
    pub fn failed(&mut self, err: &anyhow::Error) -> bool {
        let new = self.since.is_none();
        if new {
            self.since = Some(Instant::now());
            tracing::warn!(err = format!("{err:#}"), "{} failed; retrying", self.what);
        }
        new
    }

    pub fn is_down(&self) -> bool {
        self.since.is_some()
    }

    pub fn worked(&mut self) {
        if let Some(since) = self.since.take() {
            let down_s = since.elapsed().as_secs();
            tracing::info!(down_s, "{} back", self.what);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_first_failure_of_an_outage_is_new() {
        let mut outage = Outage::new("test");
        let err = anyhow::anyhow!("refused");
        assert!(outage.failed(&err));
        assert!(!outage.failed(&err));
        outage.worked();
        assert!(outage.failed(&err));
    }
}
