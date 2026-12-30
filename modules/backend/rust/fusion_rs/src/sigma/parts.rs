//! The counts over a time window that no part of an upload reaches alone: a large file is read in parts, and an
//! export can have one small file for each 5 minutes. Each part leaves here the events that it counted without a
//! hit, and the groups that it did report: `left` in pass.rs.
use super::correlate::{correlate, Seen};
use super::engine::Rules;
use super::pass::{count_row, ABOUT, MOST};
use crate::schema::Dict;
use crate::value::{Item, Row, Val};
use rustc_hash::FxHashSet;
use std::sync::Arc;

type Group = Vec<Box<str>>;

pub struct Counts {
    rules: Arc<Rules>,
    of: Dict<u32, Vec<(f64, Seen, Row)>>,
    done: FxHashSet<(u32, Group)>,
    found: Vec<Item>,
    visits: crate::behaviour::Visits,
}

impl Counts {
    pub fn new(rules: Arc<Rules>) -> Counts {
        Counts { rules, of: Dict::default(), done: FxHashSet::default(), found: Vec::new(), visits: Default::default() }
    }

    pub fn add(&mut self, left: &Val) {
        let Val::List(left) = left else { return };
        for one in left {
            if let Val::Dict(of) = one {
                ["visits", "asked"].iter().filter_map(|k| of.get(k)).for_each(|v| self.visits.add(v));
                continue;
            }
            let Val::List(one) = one else { continue };
            let [Val::Str(id), t, Val::List(group), value, Val::List(about)] = &one[..] else { continue };
            let Some(rule) = self.rules.correlations.iter().position(|c| *c.id == **id).map(|i| i as u32) else { continue };
            let group: Group = group.iter().map(|g| g.to_text().into()).collect();
            let Some(t) = t.number() else {
                self.done.insert((rule, group));
                continue;
            };
            let about = Row(ABOUT.iter().zip(about).filter(|(_, v)| v.truthy()).map(|(k, v)| ((*k).into(), v.clone())).collect());
            self.of.entry(rule).or_default().push((t, Seen { rule, group, value: value.as_str().map(Into::into) }, about));
        }
        for i in 0..self.of.len() {
            if self.of[i].len() > 2 * MOST {
                self.count(i);
                let l = &mut self.of[i];
                l.sort_by(|a, b| a.0.total_cmp(&b.0));
                l.drain(..l.len() - MOST);
            }
        }
    }

    fn count(&mut self, i: usize) {
        let l: Vec<&(f64, Seen, Row)> = self.of[i].iter().filter(|x| !self.done.contains(&(x.1.rule, x.1.group.clone()))).collect();
        let rows: Vec<(Option<f64>, &[Seen])> = l.iter().map(|x| (Some(x.0), std::slice::from_ref(&x.1))).collect();
        let mut done = Vec::new();
        for h in correlate(&self.rules, &rows) {
            let mut row = count_row(&h, &h.members.iter().map(|i| &l[*i].2).collect::<Vec<_>>());
            row.raw.set("example_rows", Val::List(Vec::new()));    // they are rows of several parts
            self.found.push(row);
            done.push(h.key);
        }
        self.done.extend(done);
    }

    pub fn rows(&mut self) -> Vec<Item> {
        (0..self.of.len()).for_each(|i| self.count(i));
        let mut found = std::mem::take(&mut self.found);
        found.append(&mut self.visits.rows(&crate::columns::rules::get().behaviour));
        found
    }
}
