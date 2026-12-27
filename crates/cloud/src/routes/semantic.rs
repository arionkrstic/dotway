//! Query-seeded, rank-one latent semantic analysis of the supplied corpus only.
use std::collections::BTreeMap;

const MAX_DOCS: usize = 512;
const MAX_TERMS: usize = 8192;

fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    let end = text.floor_char_boundary(text.len().min(16_384));
    text[..end]
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .take(512)
        .map(str::to_lowercase)
        .filter(|s| {
            !matches!(
                s.as_str(),
                "a" | "an" | "the" | "and" | "of" | "to" | "in" | "is"
            )
        })
}

fn normalize(values: &mut [f64]) {
    let norm = values.iter().map(|v| v * v).sum::<f64>().sqrt();
    if norm > 0.0 {
        for value in values {
            *value /= norm;
        }
    }
}

/// Returns original indices, highest score first. Callers supply approved documents
/// in priority order; only the first MAX_DOCS participate in the local model.
pub(super) fn rank(query: &str, documents: &[String]) -> Vec<(usize, f64)> {
    let mut vocab = BTreeMap::new();
    let mut frequency = Vec::new();
    let mut rows = Vec::new();
    for doc in documents.iter().take(MAX_DOCS) {
        let mut counts = BTreeMap::new();
        for word in words(doc) {
            let id = match vocab.get(&word) {
                Some(&id) => id,
                None if vocab.len() < MAX_TERMS => {
                    let id = vocab.len();
                    vocab.insert(word, id);
                    frequency.push(0.0_f64);
                    id
                }
                None => continue,
            };
            *counts.entry(id).or_insert(0.0_f64) += 1.0;
        }
        for &id in counts.keys() {
            frequency[id] += 1.0;
        }
        rows.push(counts.into_iter().collect::<Vec<_>>());
    }

    let n = rows.len() as f64;
    let idf = |id: usize| 1.0 + ((1.0 + n) / (1.0 + frequency[id])).ln();
    let mut terms = vec![0.0; vocab.len()];
    for word in words(query) {
        if let Some(&id) = vocab.get(&word) {
            terms[id] = idf(id);
        }
    }
    if terms.iter().all(|&v| v == 0.0) {
        return Vec::new();
    }
    normalize(&mut terms);
    for row in &mut rows {
        let mut norm = 0.0;
        for (id, weight) in row.iter_mut() {
            *weight = (1.0 + weight.ln()) * idf(*id);
            norm += *weight * *weight;
        }
        let norm = norm.sqrt();
        for (_, weight) in row {
            *weight /= norm;
        }
    }

    // Sparse normalized TF-IDF matrix A. Power iteration on AAᵀ estimates
    // the leading left singular vector reachable from Aq. Stop early to
    // preserve query locality; disconnected documents stay exactly zero.
    let project = |terms: &[f64]| {
        rows.iter()
            .map(|row| row.iter().map(|&(id, w)| w * terms[id]).sum::<f64>())
            .collect::<Vec<_>>()
    };
    let direct = project(&terms);
    let mut latent = direct.clone();
    for _ in 0..4 {
        terms.fill(0.0);
        for (row, score) in rows.iter().zip(&latent) {
            for &(id, weight) in row {
                terms[id] += weight * score;
            }
        }
        latent = project(&terms);
        normalize(&mut latent);
    }

    let mut hits = direct
        .into_iter()
        .zip(latent)
        .enumerate()
        .filter_map(|(i, (cosine, topic))| {
            let score = 0.6 * cosine + 0.4 * topic;
            (score > 0.0).then_some((i, score.min(1.0)))
        })
        .collect::<Vec<_>>();
    hits.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retrieves_an_indirect_match_through_the_corpus() {
        let docs = ["rocket launch orbit", "orbit satellite", "garden roses"].map(String::from);
        let hits = rank("ROCKET!", &docs);
        assert_eq!(hits.iter().map(|h| h.0).collect::<Vec<_>>(), [0, 1]);
        assert!(hits[0].1 > hits[1].1 && hits[1].1 > 0.0);
        assert_eq!(hits, rank("rocket", &docs));
        assert!(rank("rocket", &docs[1..]).is_empty());
    }

    #[test]
    fn no_signal_means_no_results() {
        let docs = ["the train", "the station", ""].map(String::from);
        for query in ["", "!!!", "the volcano"] {
            assert!(rank(query, &docs).is_empty());
        }
        assert!(rank("train", &[]).is_empty());
    }

    #[test]
    fn ties_keep_input_order_and_scores_are_bounded() {
        let docs = vec!["café".to_owned(); MAX_DOCS + 1];
        let hits = rank("CAFÉ", &docs);
        assert_eq!(hits.len(), MAX_DOCS);
        for (i, (index, score)) in hits.into_iter().enumerate() {
            assert_eq!(index, i);
            assert!(score > 0.0 && score <= 1.0);
        }
    }
}
