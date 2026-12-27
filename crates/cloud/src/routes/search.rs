use serde_json::{Value, json};

const RESULTS: usize = 20;
const PASSAGE: usize = 512;
const MAX_DOCUMENTS: usize = 512;

// MCP duplicates each result as escaped text and structured JSON. Keep both
// representations inside the shared relay response limit.
fn page(
    items: impl Iterator<Item = Value>,
    target: u64,
    list: bool,
) -> dotway_agents::Result<Value> {
    let mut used = 0;
    let mut current = 0;
    let mut data = vec![];
    for item in items {
        let size = item.to_string().len() + 1;
        if size > 80000 {
            return Err(dotway_agents::Error::Invalid);
        }
        if used + size > 80000 {
            current += 1;
            used = 0;
        }
        if current > target {
            break;
        }
        if current == target {
            data.push(item);
        }
        used += size;
    }
    if current < target {
        return Err(dotway_agents::Error::Invalid);
    }
    let mut v = if list {
        json!({"sessions":data.iter().map(|v|&v["sessionId"]).collect::<Vec<_>>(),"details":data})
    } else {
        json!({"chunks":data})
    };
    if current > target {
        v["nextPage"] = json!(current);
    }
    Ok(v)
}
pub(super) fn list_page(rows: Vec<Value>, target: u64) -> dotway_agents::Result<Value> {
    page(rows.into_iter(), target, true)
}
pub(super) fn read_page(chunks: &[String], target: u64) -> dotway_agents::Result<Value> {
    let parts = chunks.iter().flat_map(|s| {
        let mut rest = Some(s.as_str());
        std::iter::from_fn(move || {
            let text = rest.take()?;
            let end = text.floor_char_boundary(text.len().min(12000));
            if end < text.len() {
                rest = Some(&text[end..]);
            }
            Some(json!(&text[..end]))
        })
    });
    page(parts, target, false)
}

pub(super) fn keyword(session: &str, query: &str, chunks: &[String]) -> Value {
    let q = query.trim().to_lowercase();
    let mut matches = chunks
        .iter()
        .enumerate()
        .filter(|(_, s)| s.to_lowercase().contains(&q));
    let hits: Vec<_> = matches
        .by_ref()
        .take(20)
        .map(|(i, s)| {
            if s.len() <= 512 {
                return json!({"index":i,"text":s});
            }
            let result = search(query, false, vec![(session.to_owned(), vec![s.clone()])]);
            json!({"index":i,"text":result["matches"][0]["text"],"excerpt":true})
        })
        .collect();
    json!({"session":session,"hits":hits,"more":matches.next().is_some()})
}

pub(super) fn search(query: &str, semantic: bool, histories: Vec<(String, Vec<String>)>) -> Value {
    let query = query.trim();
    if query.is_empty() || query.len() > 256 {
        return json!({"matches": []});
    }

    let needle = query.to_lowercase();
    let overlap = needle.chars().count() - 1;
    let mut documents = Vec::new();
    let mut sessions = Vec::new();
    let mut best: Vec<(usize, &str, &str)> = Vec::new();
    'corpus: for (session, chunks) in &histories {
        for chunk in chunks {
            let mut rest = chunk.as_str();
            while !rest.is_empty() {
                let end = rest
                    .char_indices()
                    .nth(PASSAGE)
                    .map_or(rest.len(), |(i, _)| i);
                let passage = &rest[..end];
                let mut advance = end;
                if semantic {
                    if !passage.trim().is_empty() {
                        documents.push(passage.to_owned());
                        sessions.push(session);
                        if documents.len() == MAX_DOCUMENTS {
                            break 'corpus;
                        }
                    }
                } else {
                    let count = passage.to_lowercase().matches(needle.as_str()).count();
                    if count > 0 {
                        let pos = best.partition_point(|&(score, _, _)| score >= count);
                        if pos < RESULTS {
                            best.insert(pos, (count, session, passage));
                            best.truncate(RESULTS);
                        }
                    } else if end < rest.len() && overlap > 0 {
                        // Retain enough original characters for a boundary-spanning
                        // match. Lowercasing may change UTF-8 byte offsets.
                        advance = passage
                            .char_indices()
                            .nth(PASSAGE - overlap)
                            .map_or(end, |(i, _)| i);
                    }
                }
                rest = &rest[advance..];
            }
        }
    }

    let matches: Vec<Value> = if semantic && !documents.is_empty() {
        super::semantic::rank(query, &documents)
            .into_iter()
            .filter(|&(_, score)| score.is_finite() && score > 0.0)
            .take(RESULTS)
            .map(|(i, score)| {
                json!({"sessionId": sessions[i], "text": documents[i], "score": score})
            })
            .collect()
    } else {
        best.into_iter()
            .map(|(count, session, text)| {
                json!({"sessionId": session, "text": text, "score": count as f64})
            })
            .collect()
    };
    let mut result = json!({"matches": matches});
    if documents.len() == MAX_DOCUMENTS || matches.len() == RESULTS {
        result["truncated"] = json!(true);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_read_is_lossless_and_fits_relay() {
        let original = "\"🦀\n".repeat(100000);
        let mut joined = String::new();
        for page in 0..100 {
            let v = read_page(&[original.clone()], page).unwrap();
            assert!(
                json!({"structuredContent":v,"content":[{"text":v.to_string()}]})
                    .to_string()
                    .len()
                    < 524000
            );
            for s in v["chunks"].as_array().unwrap() {
                joined.push_str(s.as_str().unwrap());
            }
            if v.get("nextPage").is_none() {
                break;
            }
        }
        assert_eq!(joined, original);
    }

    #[test]
    fn keyword_ranks_literal_phrases_across_sessions() {
        let histories = vec![
            ("first".into(), vec!["Blue moon".into(), "moon blue".into()]),
            ("second".into(), vec!["blue moon, BLUE MOON".into()]),
        ];
        assert_eq!(
            search(" Blue Moon ", false, histories),
            json!({"matches": [
                {"sessionId":"second", "text":"blue moon, BLUE MOON", "score":2.0},
                {"sessionId":"first", "text":"Blue moon", "score":1.0}
            ]})
        );
    }

    #[test]
    fn unicode_match_straddling_a_passage_boundary_is_returned_once() {
        let text = format!(
            "{}Été東京{}",
            "🦀".repeat(3 * PASSAGE - 1),
            "界".repeat(PASSAGE)
        );
        let result = search("été東京", false, vec![("a".into(), vec![text])]);
        let hits = result["matches"].as_array().unwrap();
        assert_eq!(hits.len(), 1);
        let snippet = hits[0]["text"].as_str().unwrap();
        assert!(snippet.contains("Été東京"));
        assert!(snippet.chars().count() <= PASSAGE);
    }

    #[test]
    fn limit_applies_after_ranking() {
        let mut chunks = vec!["hit".to_owned(); RESULTS + 1];
        chunks.push("hit hit".into());
        let result = search("hit", false, vec![("a".into(), chunks)]);
        assert_eq!(result["matches"].as_array().unwrap().len(), RESULTS);
        assert_eq!(result["matches"][0]["text"], "hit hit");
    }

    #[test]
    fn blank_queries_and_empty_histories_return_no_matches() {
        for semantic in [false, true] {
            let histories = vec![("a".into(), vec!["hello".into()])];
            assert_eq!(search("  ", semantic, histories), json!({"matches":[]}));
            assert_eq!(search("hello", semantic, vec![]), json!({"matches":[]}));
        }
    }

    #[test]
    fn semantic_scores_stay_with_their_source_passages() {
        let histories = vec![
            ("a".into(), vec!["garden flowers".into()]),
            (
                "b".into(),
                vec!["rust compiler ownership".into(), "rust compiler".into()],
            ),
        ];
        let result = search("rust compiler", true, histories);
        let hits = result["matches"].as_array().unwrap();
        assert_eq!(hits[0]["sessionId"], "b");
        assert!(hits[0]["text"].as_str().unwrap().contains("compiler"));
        let mut previous = f64::INFINITY;
        for hit in hits {
            let score = hit["score"].as_f64().unwrap();
            assert!(score > 0.0 && score <= previous);
            previous = score;
        }
    }
}
