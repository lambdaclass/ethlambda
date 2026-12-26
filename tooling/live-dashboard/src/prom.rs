//! Just enough of the Prometheus text format to read the node's `/metrics`.

use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, PartialEq)]
pub struct Series {
    pub labels: Vec<(String, String)>,
    pub value: f64,
}

impl Series {
    pub fn label(&self, name: &str) -> Option<&str> {
        self.labels
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// One scrape, by metric name.
#[derive(Debug, Clone, Default)]
pub struct Scrape(HashMap<String, Vec<Series>>);

impl Scrape {
    pub fn parse(text: &str) -> Self {
        let mut out: HashMap<String, Vec<Series>> = HashMap::new();
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            let Some((head, value)) = line.rsplit_once(' ') else {
                continue;
            };
            let Ok(value) = value.parse() else { continue };
            let (name, labels) = match head.split_once('{') {
                Some((name, rest)) => (name, parse_labels(rest.trim_end_matches('}'))),
                None => (head, Vec::new()),
            };
            out.entry(name.to_owned())
                .or_default()
                .push(Series { labels, value });
        }
        Self(out)
    }

    pub fn series(&self, name: &str) -> &[Series] {
        self.0.get(name).map_or(&[], Vec::as_slice)
    }

    /// Sum over every series of `name`, `None` when it was never written.
    pub fn sum(&self, name: &str) -> Option<f64> {
        let series = self.series(name);
        (!series.is_empty()).then(|| series.iter().map(|s| s.value).sum())
    }

    /// Values of `name` added up by the value of `label`.
    pub fn by(&self, name: &str, label: &str) -> HashMap<String, f64> {
        let mut out = HashMap::new();
        for series in self.series(name) {
            if let Some(key) = series.label(label) {
                *out.entry(key.to_owned()).or_default() += series.value;
            }
        }
        out
    }
}

/// One counter the collector relays: every series of `metric`, summed by
/// `labels`, under the key `short[:label value]*`.
pub struct Relayed(
    pub &'static str,
    pub &'static [&'static str],
    pub &'static str,
);

/// Current value of every relayed counter. Rounded to 0.1 µs: the full
/// precision of a seconds sum is most of the bytes streamed.
pub fn relayed(scrape: &Scrape, counters: &[Relayed]) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    for Relayed(metric, labels, short) in counters {
        for series in scrape.series(metric) {
            let mut key = (*short).to_owned();
            for label in *labels {
                key.push(':');
                key.push_str(series.label(label).unwrap_or_default());
            }
            *out.entry(key).or_insert(0.0) += series.value;
        }
    }
    for value in out.values_mut() {
        *value = (*value * 1e7).round() / 1e7;
    }
    out
}

/// Labels the node writes hold no escaped quotes, so none are handled.
fn parse_labels(text: &str) -> Vec<(String, String)> {
    text.split("\",")
        .filter_map(|pair| pair.split_once("=\""))
        .map(|(key, value)| (key.to_owned(), value.trim_end_matches('"').to_owned()))
        .collect()
}

/// The `q` quantile, interpolated inside its bucket as PromQL does, of the
/// observations made between two scrapes. `None` when there were none.
pub fn quantile(
    old: &Scrape,
    new: &Scrape,
    histogram: &str,
    label: (&str, &str),
    q: f64,
) -> Option<f64> {
    let name = format!("{histogram}_bucket");
    let cumulative = |scrape: &Scrape| -> HashMap<String, f64> {
        let mut out = HashMap::new();
        for series in scrape.series(&name) {
            if series.label(label.0) == Some(label.1)
                && let Some(le) = series.label("le")
            {
                *out.entry(le.to_owned()).or_default() += series.value;
            }
        }
        out
    };
    let before = cumulative(old);
    let mut buckets: Vec<(f64, f64)> = cumulative(new)
        .into_iter()
        .filter_map(|(le, count)| {
            let bound = if le == "+Inf" {
                f64::INFINITY
            } else {
                le.parse().ok()?
            };
            Some((bound, count - before.get(&le).copied().unwrap_or(0.0)))
        })
        .collect();
    buckets.sort_by(|a, b| a.0.total_cmp(&b.0));

    let total = buckets.last()?.1;
    if total <= 0.0 {
        return None;
    }
    let rank = q * total;
    let (mut low, mut below) = (0.0, 0.0);
    for (bound, count) in buckets {
        if count >= rank {
            if bound.is_infinite() {
                return Some(low);
            }
            return Some(low + (bound - low) * (rank - below) / (count - below).max(f64::EPSILON));
        }
        (low, below) = (bound, count);
    }
    Some(low)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_labels_and_values() {
        let scrape = Scrape::parse(
            "# HELP x y\nx{a=\"1\",b=\"two, three\"} 4\nx{a=\"2\",b=\"z\"} 1.5\nplain 7\n",
        );
        assert_eq!(scrape.series("x")[0].label("b"), Some("two, three"));
        assert_eq!(scrape.sum("x"), Some(5.5));
        assert_eq!(scrape.sum("plain"), Some(7.0));
        assert_eq!(scrape.sum("absent"), None);
        assert_eq!(scrape.by("x", "a")["2"], 1.5);
    }

    #[test]
    fn relayed_sums_over_other_labels() {
        let scrape = Scrape::parse(
            "p_sum{phase=\"cl\",source=\"gossip\"} 1.5\np_sum{phase=\"cl\",source=\"sync\"} 2\ng 3\n",
        );
        let counters = [
            Relayed("p_sum", &["phase"], "phase_s"),
            Relayed("g", &[], "gauge"),
        ];
        let expected = BTreeMap::from([("phase_s:cl".to_owned(), 3.5), ("gauge".to_owned(), 3.0)]);
        assert_eq!(relayed(&scrape, &counters), expected);
    }

    #[test]
    fn quantile_covers_only_the_window() {
        let at = |fast: u32, all: u32| {
            Scrape::parse(&format!(
                "h_bucket{{k=\"a\",le=\"1\"}} {fast}\nh_bucket{{k=\"a\",le=\"2\"}} {all}\nh_bucket{{k=\"a\",le=\"+Inf\"}} {all}\n"
            ))
        };
        // 100 fast ones before the window must not pull the median down.
        let median = quantile(&at(100, 100), &at(100, 110), "h", ("k", "a"), 0.5);
        assert_eq!(median, Some(1.5));
        assert_eq!(quantile(&at(1, 1), &at(1, 1), "h", ("k", "a"), 0.5), None);
    }
}
