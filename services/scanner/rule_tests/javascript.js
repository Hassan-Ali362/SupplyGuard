// Examples for rules/javascript.yml. Deliberately vulnerable; never executed.
const crypto = require("crypto");
const fs = require("fs");
const { exec, execFile } = require("child_process");
const serialize = require("node-serialize");

app.get("/a", (req, res) => {
  // ruleid: js-code-injection
  eval(req.query.code);
  // ok: js-code-injection
  eval("1 + 1");
  const n = parseInt(req.query.n);
  // ok: js-code-injection
  eval(n);

  const host = req.body.host;
  // ruleid: js-command-injection
  exec("ping " + host);
  // ruleid: js-command-injection
  exec(`ping ${host}`, () => {});
  // ok: js-command-injection
  execFile("ping", [host]);
  // ok: js-command-injection
  /a+/.exec(host);

  // ruleid: js-sql-injection
  db.query("SELECT * FROM t WHERE id = " + req.params.id);
  // ok: js-sql-injection
  db.query("SELECT * FROM t WHERE id = ?", [req.params.id]);

  // ruleid: js-nosql-where-injection
  users.find({ $where: `this.id == ${req.query.id}` });
  // ok: js-nosql-where-injection
  users.find({ id: req.query.id });

  // ruleid: js-path-traversal
  fs.readFile("./files/" + req.params.name, cb);
  // ok: js-path-traversal
  fs.readFile("./files/readme.txt", cb);

  // ruleid: js-ssrf
  axios.get(req.query.url);
  // ok: js-ssrf
  axios.get("https://api.example.com/items", { params: req.query });

  // ruleid: js-open-redirect
  res.redirect(req.query.next);
  // ruleid: js-open-redirect
  res.redirect(302, req.query.next);
  // ok: js-open-redirect
  res.redirect("/home");

  // ruleid: js-reflected-xss
  res.send("<p>Hello " + req.query.name + "</p>");
  // ok: js-reflected-xss
  res.send("<p>Hello " + escapeHtml(req.query.name) + "</p>");
  // ok: js-reflected-xss
  res.json({ name: req.query.name });

  // ruleid: js-insecure-deserialization
  serialize.unserialize(req.cookies.profile);
  // ok: js-insecure-deserialization
  JSON.parse(req.cookies.profile);
});

// ruleid: js-unsafe-html
el.innerHTML = value;
// ok: js-unsafe-html
el.innerHTML = "<b>fixed</b>";
// ok: js-unsafe-html
el.innerHTML = DOMPurify.sanitize(value);
// ok: js-unsafe-html
el.textContent = value;

// ruleid: js-weak-hash
crypto.createHash("md5").update(x);
// ok: js-weak-hash
crypto.createHash("sha256").update(x);

// ruleid: js-tls-verification-disabled
const agent = new https.Agent({ rejectUnauthorized: false });
// ok: js-tls-verification-disabled
const safeAgent = new https.Agent({ rejectUnauthorized: true });
// ruleid: js-tls-verification-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

// ruleid: js-insecure-random-token
const resetToken = Math.random().toString(36);
// ok: js-insecure-random-token
const colour = Math.random();
// ok: js-insecure-random-token
const sessionToken = crypto.randomUUID();
