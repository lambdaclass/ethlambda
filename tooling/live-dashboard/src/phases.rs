//! Per-block import breakdown, recovered from cumulative histograms.
//!
//! `lean_block_import_phase_seconds` is a histogram, but its `_sum` is exact.
//! Scraped more often than blocks arrive, the growth between two scrapes that
//! hold one import between them *is* that block's breakdown. When two imports
//! land in one window they cannot be told apart, so neither is reported.

use std::collections::{BTreeMap, HashMap};

use crate::prom::Scrape;

const PHASES: &str = "lean_block_import_phase_seconds";
const NEW_PAYLOAD: &str = "lean_engine_new_payload_seconds";
const STF: &str = "lean_beacon_stf_phase_seconds_sum";
/// Key of the execution client's own time, which overlaps the other phases.
pub const EL: &str = "el";

struct Totals {
    imports: f64,
    seconds: HashMap<String, f64>,
}

impl Totals {
    fn read(scrape: &Scrape) -> Self {
        let mut seconds = scrape.by(&format!("{PHASES}_sum"), "phase");
        if let Some(el) = scrape.sum(&format!("{NEW_PAYLOAD}_sum")) {
            seconds.insert(EL.to_owned(), el);
        }
        for series in scrape.series(STF) {
            if series.label("context") == Some("import")
                && let Some(phase) = series.label("phase")
            {
                seconds.insert(format!("stf:{phase}"), series.value);
            }
        }
        let imports = scrape
            .by(&format!("{PHASES}_count"), "phase")
            .get("total")
            .copied()
            .unwrap_or(0.0);
        Self { imports, seconds }
    }
}

#[derive(Default)]
pub struct PhaseTracker {
    base: Option<Totals>,
    /// The previous scrape already saw the import. Closing one scrape later
    /// lets the sections written just after `total` (`get_head`, `fcu`) land.
    pending: bool,
}

impl PhaseTracker {
    /// Milliseconds per phase of the block whose import this scrape closes.
    pub fn observe(&mut self, scrape: &Scrape) -> Option<BTreeMap<String, f64>> {
        let now = Totals::read(scrape);
        let Some(base) = self.base.as_ref().filter(|b| now.imports >= b.imports) else {
            // First scrape, or the node restarted.
            self.pending = false;
            self.base = Some(now);
            return None;
        };
        let imported = now.imports - base.imports;
        if imported == 0.0 {
            return None;
        }
        if !self.pending {
            self.pending = true;
            return None;
        }
        let phases = (imported == 1.0).then(|| {
            now.seconds
                .iter()
                .map(|(phase, sum)| {
                    let before = base.seconds.get(phase).copied().unwrap_or(0.0);
                    let ms = (sum - before) * 1000.0;
                    (phase.clone(), (ms * 1000.0).round() / 1000.0)
                })
                .filter(|(_, ms)| *ms > 0.0)
                .collect()
        });
        self.pending = false;
        self.base = Some(now);
        phases
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrape(imports: u32, total: f64, cl: f64) -> Scrape {
        Scrape::parse(&format!(
            "{PHASES}_sum{{phase=\"total\",source=\"gossip\"}} {total}\n\
             {PHASES}_sum{{phase=\"cl\",source=\"gossip\"}} {cl}\n\
             {PHASES}_count{{phase=\"total\",source=\"gossip\"}} {imports}\n"
        ))
    }

    #[test]
    fn one_import_is_reported_one_scrape_later() {
        let mut tracker = PhaseTracker::default();
        assert_eq!(tracker.observe(&scrape(5, 1.0, 0.5)), None);
        assert_eq!(tracker.observe(&scrape(6, 1.0625, 0.53125)), None);
        let phases = tracker.observe(&scrape(6, 1.0625, 0.53125)).unwrap();
        assert_eq!(phases["total"], 62.5);
        assert_eq!(phases["cl"], 31.25);
        assert_eq!(tracker.observe(&scrape(6, 1.0625, 0.53125)), None);
    }

    #[test]
    fn two_imports_in_a_window_are_not_split() {
        let mut tracker = PhaseTracker::default();
        tracker.observe(&scrape(5, 1.0, 0.5));
        tracker.observe(&scrape(6, 1.1, 0.6));
        assert_eq!(tracker.observe(&scrape(7, 1.2, 0.7)), None);
    }

    #[test]
    fn a_restart_resets_the_base() {
        let mut tracker = PhaseTracker::default();
        tracker.observe(&scrape(500, 90.0, 50.0));
        assert_eq!(tracker.observe(&scrape(1, 0.1, 0.05)), None);
        assert_eq!(tracker.observe(&scrape(1, 0.1, 0.05)), None);
    }
}
