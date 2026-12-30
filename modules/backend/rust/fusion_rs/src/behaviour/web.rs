//! services/fusion/web_behaviour.py: what one web client did over many requests. The reasons for each
//! check and threshold stand there.
use super::*;
use crate::columns::network_audit::cdn;
use std::cell::OnceCell;
use std::collections::{BTreeMap, VecDeque};

lazy_re!(LOGIN_PATH, r"(log[_-]?in|log[_-]?on|sign[_-]?in|wp-login\.php|xmlrpc\.php|/auth\b|/session|/token\b|j_security_check|owa/auth|/api/v\d+/login|/user/login|/account/login)", I);
lazy_re!(DOOR, r"^/(?:admin\w*|manage\w*|backend|backoffice|panel|cpanel|portal|console|cms|wp-admin)/?(?:(?:default|index|home|main)?\.(?:aspx?|php|jspx?|html?|do|cfm|cgi))?$", I);
lazy_re!(DATABASE, r"\.(?:sql|bak|dump|mdb|sqlite3?|db)(?:\.(?:gz|zip|7z|bz2|xz))?$", I);
lazy_re!(PATH_ID, r"(?<=/)(?:\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{16,})(?=/|$)", I);
lazy_re!(QUERY_ID, r"[?&]([\w.-]*id)=((?:\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{16,}))(?=&|$)", I);
lazy_re!(PAGE, r"[?&](offset|page|skip|start|cursor|after|start_?index|page_?(?:no|num|number|index))=([^&]+)", I);
lazy_re!(STATIC, r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp4|webm)$", I);
lazy_re!(ROBOT, r"bot\b|crawl|spider|slurp|uptime|pingdom|statuscake|site24x7|monitor|health", I);
lazy_re!(SETTINGS, r"/(?:admin\w*|settings?|config\w*|preferences|manage\w*|setup|system|users?|roles?|permissions?)(?:/|$)", I);
lazy_re!(CHATTER, r"/cdn-cgi/|/(?:rum|collect|analytics|beacon|telemetry|metrics|events?|logs?|track\w*|logout|heartbeat|ping)(?:/|$)", I);
lazy_re!(FILE, concat!(r"/[^/]*(?:import|export|backup|dump)[^/]*/.*\.(?:csv|sql|bak|zip|xlsx|gz|7z|tar|rar)$|/[^/]*(?:export|backup|dump)[^/]*\.(?:csv|sql|bak|zip|xlsx|gz|7z|tar|rar)$",
    r"|/[^/]*\bdebug\b"), I);
lazy_re!(SQL, r"union\s+(?:all\s+)?select|information_schema|\bor\s+1\s*=\s*1|\bsleep\(\d|waitfor\s+delay|'\s*or\s*'");
lazy_re!(XSS, r"<script|javascript:|onerror\s*=|<svg|<img\s");
lazy_re!(TRAVERSAL, r"\.\./\.\./|/etc/passwd|win\.ini");
lazy_re!(LOOKUP, r"\$\{(?:jndi|lower|upper|env|::-)");
lazy_re!(COMMAND, r"/bin/(?:ba)?sh|[;|]\s*(?:id|cat|wget|curl|uname|whoami)\b|\$\((?:id|cat|curl|wget|whoami)\b|cmd\.exe|powershell");
lazy_re!(CODE, r"\{\{\d+\*\d+\}\}|freemarker|<\?php|php://(?:input|filter)|allow_url_include");
lazy_re!(SECRETS, r"/\.(?:env|git|svn|aws|ssh)\b");
lazy_re!(SECRET, concat!(r"/(?:\.env(?:\.[\w-]+)?|\.git/(?:config|HEAD|index|logs/HEAD)|\.svn/(?:entries|wc\.db)|\.aws/credentials|\.ssh/[\w.]+|",
    r"\.htpasswd|\.npmrc|\.docker/config\.json|id_rsa|terraform\.tfstate|(?:actuator|manage)/(?:env|heapdump|configprops)|",
    r"docker-compose(?:[.-]\w+)?\.ya?ml|appsettings(?:\.\w+)?\.json|\.git-credentials|\.vscode/sftp\.json|\.pgpass|\.my\.cnf|\.netrc|\.s3cfg|\.boto|service-?account(?:-?key)?\.json|[\w-]*credentials?\.json|secrets?\.(?:json|ya?ml|toml)|application(?:-\w+)?\.(?:properties|ya?ml)|parameters\.ya?ml|(?:local_)?settings\.py|\.?(?:cursor/|claude/)?mcp\.json|\.claude/settings(?:\.local)?\.json|\.kube/config|",
    r"wp-config\.php[.~]\w*|(?:config|configuration|settings|database|db|backup|dump|site|www|web|",
    r"public_html)\.(?:php\.(?:bak|old|save|swp|txt)|sql|sql\.gz|zip|tar\.gz|tgz|rar|7z|bak))$"), I);
lazy_re!(MAP, concat!(r"/(?:openapi\.(?:json|ya?ml)|swagger(?:\.json|\.ya?ml|-ui(?:\.html|/)|/)|v[23]/api-docs|api-docs|server-status|",
    r"server-info|phpmyadmin/?|phpinfo\.php|actuator/?|actuator/(?:mappings|beans|metrics)|metrics|_profiler|debug/pprof|",
    r"elmah\.axd|trace\.axd)$|\.js\.map$"), I);
lazy_re!(API, r"/(api|rest|odata|v\d{1,2})/", I);
lazy_re!(TOOL, concat!(r"^-?$|curl|wget|python|aiohttp|httpx|go-http-client|libwww|^java/|okhttp|axios|node-fetch|undici|scrapy|httpie|",
    r"powershell|nuclei|zgrab|masscan|nmap|nikto|sqlmap|gobuster|dirbuster|feroxbuster|ffuf|fuzz"), I);
const SIZES: [&str; 15] = ["sc-bytes", "body_bytes_sent", "bytes_sent", "bytes", "size", "response_size", "ResponseSize", "edgeResponseBytes", "EdgeResponseBytes",
    "EdgeResponseBodyBytes", "sent_bytes", "response_body_len", "httpRequest.responseSize", "http.response.body.bytes", "http.response.bytes"];
const GATEWAY: [&str; 7] = ["urlcategory", "urlclass", "urlsupercategory", "curi", "hierarchy", "umbrellaaction", "ccl"];

/// re.sub(r"[\W_]", "", k).lower()
fn norm(k: &str) -> String {
    lower(k).chars().filter(|c| c.is_alphanumeric()).collect()
}

/// One request. `page` is host and path, `path` the path alone, `query` with its question mark.
struct Visit<'a> {
    page: String,
    path: String,
    query: String,
    site: String,
    method: String,
    status: String,
    ts: &'a Val,
    row: usize,
    weight: usize,
    raw: &'a Row,
    size: String,
}

type Seen<'v, 'a> = (f64, &'v Visit<'a>);

impl<'a> Visit<'a> {
    fn new(row: usize, r: &'a Item) -> Self {
        let n = &r.n;
        let url = get(n, "url").to_text();
        let (page, q) = url.split_once('?').unwrap_or((&url, ""));
        let q = if q.is_empty() {
            ["cs-uri-query", "clientRequestQuery", "query_string", "url.query"].iter().map(|k| r.raw.text(k)).find(|v| !v.is_empty()).unwrap_or_default()
        } else {
            q.to_string()
        };
        let rest = page.split_once("://").map_or(page, |(_, x)| x);
        let host = rest.split('/').next().unwrap_or("");
        let path = &rest[host.len()..];
        let site = lower(host.split(':').next().unwrap_or(""));
        // Cloudflare's analytics keep one of `sampleInterval` requests.
        let v = r.raw.text("sampleInterval");
        let weight = if v.len() < 7 && v.bytes().all(|c| c.is_ascii_digit()) { v.parse().unwrap_or(1).max(1) } else { 1 };
        Visit {
            page: page.into(),
            path: if path.is_empty() { "/".into() } else { path.into() },
            query: if q.is_empty() { q } else { format!("?{}", q.trim_start_matches('?')) },
            site: if site.is_empty() { lower(&text_or(get(n, "domain"))) } else { site },
            method: text_or(get(n, "http_method")).to_uppercase(),
            status: get(n, "http_status").to_text().into_owned(),
            ts: get(n, "ts"),
            row,
            weight,
            raw: &r.raw,
            size: SIZES.iter().filter_map(|k| r.raw.get(k)).find(|v| !v.blank() && v.as_str() != Some("-")).map_or_else(String::new, |v| v.to_text().into_owned()),
        }
    }
    fn ok(&self) -> bool {
        self.status.starts_with('2')
    }
    fn moved(&self) -> bool {
        matches!(&*self.status, "302" | "303")
    }
    fn read(&self) -> bool {
        self.ok() && matches!(&*self.method, "GET" | "")
    }
    fn sign_in(&self) -> bool {
        self.method == "POST" && !self.path.contains("/admin/realms/") && LOGIN_PATH.is_match(&self.page)
    }
    fn write(&self) -> bool {
        matches!(&*self.method, "POST" | "PUT" | "PATCH" | "DELETE") && !self.sign_in() && !CHATTER.is_match(&self.path)
    }
    fn shape(&self) -> String {
        PATH_ID.sub(&self.path, |_| "#".into())
    }
}

fn agents(vs: &[Seen]) -> BTreeSet<String> {
    vs.iter().flat_map(|v| v.1.raw.iter()).filter(|(k, v)| v.truthy() && k.len() >= 9 && {
        let k = norm(k);
        k.ends_with("useragent") || k.ends_with("useragentoriginal")
    }).map(|(_, v)| v.to_text().into_owned()).collect()
}

/// `_Answers`: the size of what each site gave for which path, secret paths apart. Many sites answer EVERY
/// path with their start page and 200.
struct Answers<'v> {
    of_size: FxHashMap<(&'v str, &'v str, bool), BTreeSet<&'v str>>,
    of_site: FxHashMap<&'v str, BTreeSet<&'v str>>,
    /// The secret files a site gave (true) and those it did not find
    secret: FxHashMap<(&'v str, bool), BTreeSet<&'v str>>,
}

impl<'v> Answers<'v> {
    fn new<'a: 'v>(visits: impl Iterator<Item = &'v Visit<'a>>) -> Self {
        let mut a = Answers { of_size: FxHashMap::default(), of_site: FxHashMap::default(), secret: FxHashMap::default() };
        let add = |seen: &mut BTreeSet<&'v str>, path: &'v str| {
            if seen.len() < 4 || path == "/" {             // enough to see two others
                seen.insert(path);
            }
        };
        for v in visits {
            let gone = matches!(&*v.status, "404" | "410");
            if !v.ok() && !gone || !v.ok() && !SECRET.is_match(&v.path) {
                continue;
            }
            let secret = SECRET.is_match(&v.path);         // .env and its copies have one size too: they prove no start page
            if secret {
                let seen = a.secret.entry((&v.site, !gone)).or_default();
                if seen.len() < 4 {
                    seen.insert(&v.path);
                }
            }
            if gone || v.size.is_empty() {
                continue;
            }
            add(a.of_size.entry((&v.site, &v.size, secret)).or_default(), &v.path);
            if !secret {
                add(a.of_site.entry(&v.site).or_default(), &v.path);
            }
        }
        a
    }
    /// How many other paths have this size, and is the start page one of them?
    fn same(&self, v: &Visit, secret: bool) -> (usize, bool) {
        self.of_size.get(&(&*v.site, &*v.size, secret)).map_or((0, false), |s| (s.iter().filter(|p| **p != v.path).count(), v.path != "/" && s.contains("/")))
    }
    fn start_page(&self, v: &Visit) -> bool {
        let (others, start) = self.same(v, false);
        v.size == "0" || !v.size.is_empty() && (start || others >= 2)
    }
    /// Is it known that the answer is no start page?
    fn differs(&self, v: &Visit) -> bool {
        if v.size.is_empty() {
            let n = |given| self.secret.get(&(&*v.site, given)).map_or(0, BTreeSet::len);
            return n(true) <= 2 && n(false) >= 2;
        }
        !self.start_page(v) && self.of_site.get(&*v.site).is_some_and(|s| s.iter().any(|p| **p != v.path)) && self.same(v, true).0 < 2
    }
}

/// `secrets`: one finding for each time that the address came back after an hour of quiet. No `src`: a
/// shared address.
fn secrets(p: &P, vs: &[Seen], src: Option<&Val>, answers: &Answers, out: &mut Vec<Item>) -> Res<()> {
    let quiet = p.num("quiet_s")?;
    for part in vs.chunk_by(|a, b| b.0 - a.0 <= quiet) {
        let sure: Vec<Seen> = part.iter().filter(|v| answers.differs(v.1)).copied().collect();
        let low = sure.is_empty() || src.is_some_and(|s| classify(&s.to_text()) != Some(Kind::Ip) || agents(&sure[..1]).iter().any(|a| ROBOT.is_match(a)));
        let (win, how) = if sure.is_empty() { (part, " (it is not known if this is only the start page): ") } else {
            (&*sure, if sure[0].1.size.is_empty() { ", and \"not found\" for others: " } else { ", of another size than the other pages: " })
        };
        let who = src.map_or_else(|| "Clients behind a shared address".into(), |s| s.to_text().into_owned());
        out.push(row("web-secret-given", "Web server gave a file with secrets", if low { "low".into() } else { p.val("severity") }, &members(win),
            vec![("src_ip", src.cloned().unwrap_or(Val::Null)), ("domain", (&*win[0].1.site).into()), ("url", (&*win[0].1.page).into())],
            format!("{who} asked for a file with passwords, keys or source code and got an answer with success{how}{}", first_of(win.iter().map(|v| &*v.1.page), 5))));
    }
    Ok(())
}

/// `_least`: the count that is enough in a sampled log
fn least<'v, 'a: 'v>(need: f64, vs: impl Iterator<Item = &'v Visit<'a>>) -> f64 {
    if need > 10.0 { (need / vs.map(|v| v.weight).min().unwrap_or(1) as f64).floor().max(10.0) } else { need }
}

fn members<'a>(vs: &[Seen<'_, 'a>]) -> Vec<Member<'a>> {
    vs.iter().map(|v| (v.1.ts, v.1.row)).collect()
}

/// The different texts, in order, `most` of them
fn first_of<S: AsRef<str> + Ord>(l: impl Iterator<Item = S>, most: usize) -> String {
    l.collect::<BTreeSet<S>>().iter().take(most).map(|s| s.as_ref().to_string()).collect::<Vec<_>>().join(", ")
}

/// `_rising`: do the values go up, as they do for a program that reads the next page?
fn rising(l: &[(f64, (&Visit, String))]) -> bool {
    let nums: Vec<u64> = l.iter().map(|x| &x.1.1).filter(|v| v.len() < 16 && v.bytes().all(|c| c.is_ascii_digit())).filter_map(|v| v.parse().ok()).collect();
    if (nums.len() as f64) < l.len() as f64 / 2.0 || nums.len() < 2 {
        return true;
    }
    nums.windows(2).filter(|w| w[1] > w[0]).count() as f64 >= 0.6 * (nums.len() - 1) as f64
}

type Kinds<'v, 'a> = Groups<(String, String), (f64, (&'v Visit<'a>, String))>;

/// `_reads`: for each host, the kinds of object that one client read in bulk, the largest first
fn reads<'v, 'a>(kinds: Kinds<'v, 'a>, window: f64, need: f64) -> Vec<(String, Vec<(usize, String, Vec<Member<'a>>)>)> {
    let mut found = Groups::new();
    for ((site, kind), mut l) in kinds.1 {
        let need = least(need, l.iter().map(|x| x.1.0));
        if let Some((n, win)) = densest(&mut l, window, need, |x| x.1.clone()) {
            found.push(site, (n, kind, l[win].iter().map(|x| (x.1.0.ts, x.1.0.row)).collect::<Vec<Member>>()));
        }
    }
    let mut found = found.1;
    found.iter_mut().for_each(|(_, l)| l.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1))));
    found
}

/// For each page, how often its two busiest clients called it
type Busiest<'v> = FxHashMap<&'v str, [usize; 2]>;

/// Every check of this file for one address, and the secret files that a shared address got
fn one<'v, 'a>(src: &'a Val, vs: &[Seen<'v, 'a>], on: &(dyn Fn(&str) -> Option<&'a P> + Sync), answers: &Answers, busiest: &Busiest) -> Res<(Vec<Item>, Vec<Seen<'v, 'a>>)> {
    let who = src.to_text();
    let public = src.truthy() && classify(&who) == Some(Kind::Ip);
    let (single, robot) = (OnceCell::new(), OnceCell::new());
    // Is the address one client? A private address with many browsers is a reverse proxy.
    let lone = || *single.get_or_init(|| {
        ["rayName", "RayID"].iter().any(|k| vs[0].1.raw.get(k).is_some_and(Val::truthy)) || !(cdn(&who) || !public && agents(vs).len() > 10)
    });
    let outsider = || public && !*robot.get_or_init(|| agents(&vs[..1]).iter().any(|a| ROBOT.is_match(a)));
    let ip = || ("src_ip", src.clone());
    let mut out = Vec::new();
    let (mut scan, mut sweep, mut guess) = (None::<f64>, None::<f64>, None::<f64>);
    let mut brute = None::<f64>;
    let mut guessed: BTreeSet<&str> = BTreeSet::new();     // the pages where it tried passwords: no "change" was made there

    let mut bad: Vec<Seen> = vs.iter().filter(|v| v.1.status.starts_with('4')).copied().collect();
    if let Some(p) = on("web-scan").filter(|_| bad.len() >= 10) {
        let need = least(p.num("paths")?, bad.iter().map(|v| v.1));
        if let Some((n, win)) = densest(&mut bad, p.num("window_s")?, need, |v| &*v.path).filter(|_| lone()) {
            let win = &bad[win];
            scan = Some(win[0].0);
            out.push(row("web-scan", "Web scanning", p.val("severity"), &members(win), vec![ip()], format!("{who} asked for {n} different paths that returned 4xx")));
        }
    }

    let mut logins: Vec<Seen> = vs.iter().filter(|v| v.1.sign_in()).copied().collect();
    if let Some(p) = on("web-login-brute-force") {
        let sure = p.num("sure")?;
        let mut knocks: Vec<Seen> = vs.iter().filter(|v| v.1.method == "POST" && !v.1.sign_in() && DOOR.is_match(&v.1.path)).copied().collect();
        for (l, need) in [(&mut logins, p.num("posts")?), (&mut knocks, sure)] {
          for win in windows(l, p.num("window_s")?) {
            let win = &l[win];
            let posts: usize = win.iter().map(|v| v.1.weight).sum();
            // A school behind one address: the server says 401 to a wrong password, and most were right.
            let wrong: usize = win.iter().filter(|v| v.1.status == "401").map(|v| v.1.weight).sum();
            if posts as f64 >= need && !(wrong > 0 && wrong * 2 < posts && (posts as f64) < sure) && lone() {
                if posts as f64 >= sure {
                    brute = Some(brute.map_or(win[0].0, |b| b.min(win[0].0)));
                    guessed.extend(win.iter().map(|v| &*v.1.page));
                }
                let first = win.iter().map(|v| &*v.1.page).min().unwrap_or("");
                out.push(row("web-login-brute-force", "Web login brute force", p.val("severity"), &members(win), vec![ip(), ("url", first.into())],
                    format!("{who} posted {posts} times to {}", first_of(win.iter().map(|v| &*v.1.page), 3))));
            }
          }
        }
    }

    if let Some(p) = on("web-host-sweep").filter(|_| public) {
        let mut named: Vec<Seen> = vs.iter().filter(|v| !v.1.site.is_empty()).copied().collect();
        let need = least(p.num("hosts")?, named.iter().map(|v| v.1));
        if let Some((n, win)) = densest(&mut named, p.num("window_s")?, need, |v| &*v.site).filter(|_| lone()) {
            let win = &named[win];
            if !win[0].1.raw.iter().any(|(k, _)| GATEWAY.contains(&&*norm(k))) {
                let ok: BTreeSet<&str> = win.iter().filter(|v| v.1.ok()).map(|v| &*v.1.site).collect();
                sweep = Some(win[0].0);
                let sev = if ok.len() as f64 >= p.num("answered")? && outsider() { "severity_with_answers" } else { "severity" };
                out.push(row("web-host-sweep", "One address asked for many host names", p.val(sev), &members(win), vec![ip()],
                    format!("{who} asked for {} different host names within {} min, {} of them answered{}{}", thousands(n), p.minutes("window_s")?, thousands(ok.len()),
                        if ok.is_empty() { "" } else { ": " }, first_of(ok.iter(), 5))));
            }
        }
    }

    if let Some(p) = on("web-attack-kinds") {
        let mut tried: Vec<(f64, (&Visit, &str))> = Vec::new();
        for (t, v) in vs {
            let url = format!("{}{}", v.path, v.query).replace('+', " ");
            let url = lower(&if url.contains('%') { crate::columns::cloudtrail::unquote(&url) } else { url });
            for (k, rx) in [("SQL injection", &SQL), ("cross-site scripting", &XSS), ("path traversal", &TRAVERSAL), ("lookup injection", &LOOKUP), ("command injection", &COMMAND),
                ("code injection", &CODE), ("secret files", &SECRETS)] {
                if rx.is_match(&url) {
                    tried.push((*t, (*v, k)));
                }
            }
        }
        if let Some((_, win)) = densest(&mut tried, p.num("window_s")?, p.num("kinds")?, |x| x.1).filter(|_| lone()) {
            let all = &tried[win];
            let mut win: Vec<Seen> = Vec::new();           // a request with two kinds is one request
            for (t, (v, _)) in all {
                if win.last().is_none_or(|w| w.1.row != v.row) {
                    win.push((*t, *v));
                }
            }
            scan = Some(scan.map_or(win[0].0, |s| s.min(win[0].0)));
            let answered = win.iter().filter(|v| v.1.status.starts_with(['2', '5'])).count();
            out.push(row("web-attack-kinds", "One address tried several kinds of web attack", p.val("severity"), &members(&win), vec![ip()],
                format!("{who} tried {} in {} requests within {} min, {} answered", first_of(all.iter().map(|x| x.1.1), 99), thousands(win.len()), p.minutes("window_s")?, thousands(answered))));
        }
    }

    if let Some(p) = on("web-login-guessed") {
        let (window, need) = (p.num("window_s")?, p.num("failures")?);
        let mut groups = Groups::new();
        for v in &logins {
            groups.push(&*v.1.page, *v);
        }
        for (page, l) in groups.1 {
            let (mut fails, mut oks) = (VecDeque::<Seen>::new(), VecDeque::<Seen>::new());
            let token = lower(page).contains("/token");
            for v in l {
                for q in [&mut fails, &mut oks] {
                    while q.front().is_some_and(|x| v.0 - x.0 > window) {
                        q.pop_front();
                    }
                }
                if matches!(&*v.1.status, "401" | "403") || v.1.status == "400" && token {
                    fails.push_back(v);
                } else if v.1.ok() || v.1.moved() {
                    let sum = |q: &VecDeque<Seen>| q.iter().map(|x| x.1.weight).sum::<usize>();
                    let n = sum(&fails);
                    if n as f64 >= need && n > sum(&oks) && lone() {
                        guess = Some(guess.map_or(v.0, |g| g.min(v.0)));
                        fails.push_back(v);
                        out.push(row("web-login-guessed", "Password guessing that worked", p.val("severity"), &members(fails.make_contiguous()),
                            vec![ip(), ("url", page.into()), ("domain", (&*v.1.site).into())],
                            format!("{who} was refused {} times at {page} within {} min, then signed in at {}", thousands(n), p.minutes("window_s")?, v.1.ts.to_text())));
                        break;
                    }
                    oks.push_back(v);
                }
            }
        }
    }

    // -- what the address read and changed
    let each = |l: &[(usize, String, Vec<Member>)], what: &str| l.iter().take(5).map(|(n, k, _)| format!("{} {what} {k}", thousands(*n))).collect::<Vec<_>>().join(", ");
    let from = |site: &str| if site.is_empty() { "this server".to_string() } else { site.to_string() };
    if let Some(p) = on("web-bulk-read") {
        let mut kinds: Kinds = Groups::new();
        for (t, v) in vs.iter().filter(|v| v.1.read() && !STATIC.is_match(&v.1.path)) {
            let kind = v.shape();
            if let Some(m) = QUERY_ID.search(&v.query) {
                kinds.push((v.site.clone(), format!("{kind}?{}=#", m.get(1).unwrap_or(""))), (*t, (*v, format!("{}?{}", v.path, m.get(2).unwrap_or("")))));
            } else if kind != v.path {
                kinds.push((v.site.clone(), kind), (*t, (*v, v.path.clone())));
            }
        }
        // One number after the other, from an API or with a script. (In the pages of a shop, a reader and a search engine do this too.)
        let mut walks: Kinds = Groups::new();
        let script = agents(vs).iter().any(|a| TOOL.is_match(a));
        for (k, l) in kinds.1.iter().filter(|(_, l)| script || l.iter().any(|x| API.is_match(&x.1.0.path))) {
            let mut l: Vec<_> = l.iter().filter_map(|x| Some((x.0, x.1.1.rsplit(['/', '=']).next()?.parse::<u64>().ok()?, x))).collect();
            l.sort_by(|a, b| a.0.total_cmp(&b.0));
            for run in l.chunk_by(|a, b| b.1 == a.1 + 1).filter(|r| r.len() as f64 >= p.num("in_order").unwrap_or(50.0)) {
                run.iter().for_each(|x| walks.push(k.clone(), x.2.clone()));
            }
        }
        let mut found = reads(kinds, p.num("window_s")?, p.num("objects")?);
        if found.is_empty() {
            found = reads(walks, p.num("in_order_s")?, p.num("in_order")?);
        }
        for (site, l) in found.into_iter().filter(|_| lone()) {
            let sev = if outsider() { p.val("severity") } else { "low".into() };
            out.push(row("web-bulk-read", "One client read many objects of one kind", sev, &l[0].2, vec![ip(), ("domain", (&*site).into()), ("url", format!("{site}{}", l[0].1).into())],
                format!("{who} read within {} min from {}: {}", p.minutes("window_s")?, from(&site), each(&l, "different objects of"))));
        }
    }
    if let Some(p) = on("web-page-walk") {
        let mut kinds: Kinds = Groups::new();
        for (t, v) in vs.iter().filter(|v| v.1.read()) {
            if let Some(m) = PAGE.search(&v.query) {
                kinds.push((v.site.clone(), format!("{}?{}=", v.shape(), m.get(1).unwrap_or(""))), (*t, (*v, m.get(2).unwrap_or("").to_string())));
            }
        }
        kinds.1.retain(|(_, l)| rising(l));
        for (site, l) in reads(kinds, p.num("window_s")?, p.num("pages")?).into_iter().filter(|_| lone()) {
            let sev = if guess.is_some() { p.val("severity_after_guess") } else if outsider() { p.val("severity") } else { "low".into() };
            out.push(row("web-page-walk", "One client copied a list page by page", sev, &l[0].2, vec![ip(), ("domain", (&*site).into()), ("url", format!("{site}{}", l[0].1).into())],
                format!("{who} read within {} min from {}: {}", p.minutes("window_s")?, from(&site), each(&l, "pages of"))));
        }
    }
    let since = [scan, sweep, guess, brute].into_iter().flatten().reduce(f64::min);
    if let (Some(p), Some(since)) = (on("web-changes-after"), since) {
        let win: Vec<Seen> = vs.iter().filter(|v| v.0 >= since && v.1.ok() && v.1.write() && !guessed.contains(&*v.1.page)).copied().collect();
        let need = if guess.is_some() { 1.0 } else { p.num("writes")? };
        if win.len() as f64 >= need && lone() {
            let mut top: BTreeMap<String, usize> = BTreeMap::new();
            win.iter().for_each(|v| *top.entry(format!("{} {}{}", v.1.method, v.1.site, v.1.shape())).or_default() += 1);
            let mut top: Vec<_> = top.into_iter().collect();
            top.sort_by_key(|x| std::cmp::Reverse(x.1));
            let top: Vec<String> = top.iter().take(8).map(|(k, c)| format!("{k} ({})", thousands(*c))).collect();
            let count = |f: fn(&Visit) -> String| thousands(win.iter().map(|v| f(v.1)).collect::<BTreeSet<_>>().len());
            let why = if guess.is_some() { "guessing a password" } else if sweep.is_some() { "a sweep over host names" } else if scan.is_some() { "a scan" } else { "many sign-in attempts" };
            let sev = if guess.is_none() && sweep.is_none() { "severity_after_scan" } else { "severity" };
            out.push(row("web-changes-after", "Changes by an address that attacked the web site", p.val(sev), &members(&win), vec![ip()],
                format!("{who} made {} changes that were accepted after {why}: {} paths on {} host(s): {}", thousands(win.len()), count(|v| v.page.clone()), count(|v| v.site.clone()), top.join(", "))));
        }
    }
    if let Some(p) = on("web-blind-write") {
        let tries: Vec<Seen> = vs.iter().filter(|v| v.1.write() && SETTINGS.is_match(&v.1.path) && !guessed.contains(&*v.1.page)).copied().collect();
        let done: Vec<Seen> = tries.iter().filter(|v| v.1.ok()).copied().collect();
        let first = logins.iter().find(|v| v.1.ok() || v.1.moved()).map(|v| v.0);
        if let Some(last) = done.last().filter(|_| first.is_none_or(|f| done[0].0 < f) && lone()) {
            let refused: usize = tries.iter().filter(|v| v.1.status.starts_with('4') && v.0 <= last.0).map(|v| v.1.weight).sum();
            let sev = if refused as f64 >= p.num("refused")? { p.val("severity") } else { "low".into() };
            out.push(row("web-blind-write", "Setting changed by an address with no sign-in", sev, &members(&done), vec![ip(), ("url", (&*done[0].1.page).into())],
                format!("{who} made {} accepted change(s) on settings or administration paths and the log shows no sign-in before; {} were refused: {}", thousands(done.len()), thousands(refused),
                    first_of(done.iter().map(|v| format!("{}{}", v.1.site, v.1.shape())), 5))));
        }
    }
    if let Some(p) = on("web-file-taken") {
        let files: Vec<Seen> = vs.iter().filter(|v| v.1.read() && FILE.is_match(&v.1.path) && !STATIC.is_match(&v.1.path) && !answers.start_page(v.1)).copied().collect();
        if !files.is_empty() && lone() {
            let pages: BTreeSet<&str> = files.iter().map(|v| &*v.1.page).collect();
            let database = files.iter().any(|v| DATABASE.is_match(&v.1.path));
            let sev = if since.is_some() && database { p.val("severity_database") } else if since.is_some() || database && outsider() { p.val("severity") } else { "low".into() };
            out.push(row("web-file-taken", "Export, backup or debug page read", sev, &members(&files),
                vec![ip(), ("url", (&*files[0].1.page).into())],
                format!("{who} read {} export, backup or debug address(es){}: {}", thousands(pages.len()), if since.is_some() { ", and it attacked the web site too" } else { "" },
                    first_of(pages.iter(), 5))));
        }
    }
    if let (Some(p), Some(since)) = (on("web-much-taken"), since) {
        let window = p.num("window_s")?;
        let got: Vec<(Seen, usize)> = vs.iter().filter(|v| v.0 >= since && v.1.ok() && !guessed.contains(&*v.1.page) && !LOGIN_PATH.is_match(&v.1.page) && v.1.size.len() < 13 && !v.1.size.is_empty() && v.1.size.bytes().all(|c| c.is_ascii_digit()))
            .filter_map(|v| Some((*v, v.1.size.parse::<usize>().ok()? * v.1.weight))).collect();
        let (mut most, mut best, mut total, mut first) = (0usize, 0..0, 0usize, 0usize);
        for (i, x) in got.iter().enumerate() {
            total += x.1;
            while x.0.0 - got[first].0.0 > window {
                total -= got[first].1;
                first += 1;
            }
            if total > most {
                (most, best) = (total, first..i + 1);
            }
        }
        if most > 0 && most as f64 >= p.num("bytes")? && lone() {
            let mut large: BTreeMap<String, usize> = BTreeMap::new();
            got[best.clone()].iter().for_each(|(v, n)| *large.entry(format!("{}{}", v.1.site, v.1.shape())).or_default() += n);
            let mut large: Vec<_> = large.into_iter().collect();
            large.sort_by_key(|x| std::cmp::Reverse(x.1));
            let large: Vec<String> = large.iter().take(5).map(|(k, n)| format!("{k} ({} MB)", thousands(n / 1_000_000))).collect();
            let win: Vec<Seen> = got[best].iter().map(|x| x.0).collect();
            out.push(row("web-much-taken", "Large amount of data sent to an address that attacked the web site", p.val("severity"), &members(&win), vec![ip()],
                format!("The web server sent {} MB to {who} within {} min after it attacked the web site: {}", thousands(most / 1_000_000), p.minutes("window_s")?, large.join(", "))));
        }
    }
    // One client that calls one page all the time: codes, numbers or accounts that a program tries, or a flood. All answers can be
    // 200 then: 4.4 million calls of one API in seven hours met no other check. Its next client made 1,500 in an hour (2026-12-30).
    if let Some(p) = on("web-flood").filter(|_| outsider()) {
        let (need, more, window) = (p.num("requests")?, p.num("times_more")?, p.num("window_s")?);
        let mut pages = Groups::new();
        for v in vs.iter().filter(|v| !STATIC.is_match(&v.1.path)) {
            pages.push(&*v.1.page, *v);
        }
        for (page, mut l) in pages.1 {
            let all: usize = l.iter().map(|v| v.1.weight).sum();
            let other = busiest.get(page).map_or(0, |b| if b[0] == all { b[1] } else { b[0] });
            if (all as f64) < need || (all as f64) < more * other as f64 || !lone() {
                continue;
            }
            let win = longest(&mut l, window);
            let win = &l[win];
            let n: usize = win.iter().map(|v| v.1.weight).sum();
            if n as f64 >= need {
                let ok: usize = win.iter().filter(|v| v.1.ok()).map(|v| v.1.weight).sum();
                let slowed: usize = win.iter().filter(|v| v.1.status == "429").map(|v| v.1.weight).sum();
                out.push(row("web-flood", "One client called one page very many times", p.val(if since.is_some() { "severity_after_attack" } else { "severity" }), &members(win),
                    vec![ip(), ("url", page.into())],
                    format!("{who} called {page} {} times within {} min, {} answered with success, {} refused as too many. {}{}", thousands(n), p.minutes("window_s")?, thousands(ok), thousands(slowed),
                        if other > 0 { format!("The next client called it {} times", thousands(other)) } else { "No other client called it".into() }, if since.is_some() { ". The address attacked the web site too" } else { "" })));
            }
        }
    }
    let mut shared = Vec::new();
    if let Some(p) = on("web-secret-given") {
        let given: Vec<Seen> = vs.iter().filter(|v| v.1.read() && SECRET.is_match(&v.1.path) && !answers.start_page(v.1)).copied().collect();
        if !given.is_empty() && lone() {
            secrets(p, &given, Some(src), answers, &mut out)?;
        } else {
            shared = given;
        }
    }
    if let Some(p) = on("web-mapped") {
        let mut pages: Vec<Seen> = vs.iter().filter(|v| v.1.read() && MAP.is_match(&v.1.path) && !answers.start_page(v.1)).copied().collect();
        let need = p.num("pages")?;
        if let Some((n, win)) = densest(&mut pages, p.num("window_s")?, need, |v| &*v.path).filter(|_| lone() && public) {
            let win = &pages[win];
            let mut agents = agents(win);
            if agents.is_empty() {
                agents.insert(String::new());
            }
            if agents.iter().any(|a| TOOL.is_match(a)) && !agents.iter().any(|a| ROBOT.is_match(a)) {
                let sure = win.iter().filter(|v| answers.differs(v.1)).count() as f64 >= need;
                out.push(row("web-mapped", "Script mapped a web application", if sure { p.val("severity") } else { "low".into() }, &members(win), vec![ip(), ("url", (&*win[0].1.page).into())],
                    format!("{who} read {} pages that describe the application or its server: {}", thousands(n), first_of(win.iter().map(|v| &*v.1.page), 5))));
            }
        }
    }
    Ok((out, shared))
}

/// The server refused an address, and new addresses go on with the same page and the same browser name. A name that
/// others had before is a usual browser. A log can begin with the block (the server changes the file at midnight):
/// then only this tells them from people, whose browser loads pictures and scripts too: they call nearly only that page.
fn evaded<'a>(p: &P, groups: &[(K<'a>, Vec<Seen<'_, 'a>>)], out: &mut Vec<Item>) -> Res<()> {
    let (refused, calls, addresses, window) = (p.num("refused")?, p.num("calls")?, p.num("addresses")?, p.num("window_s")?);
    let agent = |v: &Seen| agents(&[*v]).pop_first().unwrap_or_default();
    for (src, vs) in groups {
        let no: Vec<Seen> = vs.iter().filter(|v| matches!(&*v.1.status, "429" | "403")).copied().collect();
        let Some(last) = no.last().filter(|_| no.iter().map(|v| v.1.weight).sum::<usize>() as f64 >= refused) else { continue };
        let (from, page, name) = (no[0].0, &*last.1.page, agent(last));
        if !name.starts_with("Mozilla/") {                 // an app has one name on all phones, and calls one page
            continue;
        }
        let same = |v: &&Seen| v.1.page == page && agent(v) == name;
        let before = groups.iter().filter(|g| g.0 != *src && g.1[0].0 < from && g.1.iter().any(|v| v.0 < from && agent(v) == name)).count();
        let mut new: Vec<(&Val, Vec<Seen>)> = groups.iter().filter(|g| g.0 != *src && g.1[0].0 >= from)
            .map(|g| (g.0.0, g.1.iter().filter(|v| v.0 <= from + window).filter(same).copied().collect::<Vec<Seen>>(), g.1.iter().filter(|v| v.0 <= from + window).count()))
            .filter(|x| x.1.len() as f64 >= calls && x.1.len() * 10 >= x.2 * 9).map(|x| (x.0, x.1)).collect();
        if (new.len() as f64) < addresses || new.len() <= 2 * before {
            continue;
        }
        new.sort_by_key(|x| std::cmp::Reverse(x.1.len()));
        let win: Vec<Seen> = new.iter().flat_map(|x| x.1.iter().copied()).collect();
        let who: Vec<_> = new.iter().map(|x| x.0.to_text()).collect();
        out.push(row("web-block-evaded", "New addresses went on after the server refused one", p.val("severity"), &members(&win), vec![("src_ip", src.0.clone()), ("ips", list(&who, 50)), ("url", page.into())],
            format!("The server refused {} {} times. After that, {} new addresses called {page} {} times with the same browser name: {}", src.0.to_text(), thousands(no.len()), thousands(new.len()), thousands(win.len()),
                who.iter().take(8).map(|w| &**w).collect::<Vec<_>>().join(", "))));
    }
    Ok(())
}

/// `run`: every check of this file
pub(super) fn run<'a>(rows: &Rows<'a>, on: &(dyn Fn(&str) -> Option<&'a P> + Sync)) -> Res<Vec<Item>> {
    let visits: Vec<(&'a Val, f64, Visit<'a>)> = rows.par_iter().enumerate().filter_map(|(i, (r, t))| {
        let src = get(&r.n, "src_ip");
        (src.truthy() && get(&r.n, "url").truthy() && get(&r.n, "http_status").truthy()).then_some(())?;
        Some((src, (*t)?, Visit::new(i, r)))
    }).collect();
    let mut groups = Groups::new();
    for (src, t, v) in &visits {
        groups.push(K::of(src)?, (*t, v));
    }
    let answers = Answers::new(visits.iter().map(|v| &v.2));
    let mut calls: FxHashMap<(&str, usize), usize> = FxHashMap::default();
    for (i, (_, vs)) in groups.1.iter().enumerate() {
        vs.iter().for_each(|v| *calls.entry((&*v.1.page, i)).or_default() += v.1.weight);
    }
    let mut busiest = Busiest::default();
    for ((page, _), n) in calls {
        let b = busiest.entry(page).or_default();
        if n > b[0] { *b = [n, b[0]] } else { b[1] = b[1].max(n) }
    }
    let got: Vec<Res<_>> = groups.1.par_iter_mut().map(|(src, vs)| {
        by_time(vs);
        one(src.0, vs, on, &answers, &busiest)
    }).collect();
    let (mut out, mut shared) = (Vec::new(), Groups::new());
    if let Some(p) = on("web-block-evaded") {
        evaded(p, &groups.1, &mut out)?;
    }
    for l in got {
        let (items, given) = l?;
        out.extend(items);
        given.into_iter().for_each(|v| shared.push(&*v.1.site, v));
    }
    for (_, mut vs) in shared.1 {
        by_time(&mut vs);
        if let Some(p) = on("web-secret-given") {
            secrets(p, &vs, None, &answers, &mut out)?;
        }
    }
    Ok(out)
}
