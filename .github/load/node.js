'use strict';

const cluster = require('node:cluster');
const os = require('node:os');
const mode = process.env.MODE || 'none';
const port = Number(process.argv[2] || 18080);

if (cluster.isPrimary && process.env.WIQA_SINGLE_PROCESS !== '1') {
  const count = Math.max(1, Number(process.env.WIQA_WORKERS || os.availableParallelism()));
  const workers = Array.from({ length: count }, () => cluster.fork());
  process.on('SIGTERM', () => workers.forEach((worker) => worker.process.kill('SIGTERM')));
} else {
  const express = require('express');
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(process.env.DB);
  const app = express();
  app.use(express.json());
  if (mode !== 'none') {
    const wiqa = require(process.env.WIQA_DIR);
    app.use(wiqa.express({ mode: 'block', logger: { warn() {}, error() {}, info() {} } }));
  }
  app.get('/page', (_req, res) => res.type('html').send('<html><body><h1>shop</h1></body></html>'));
  app.post('/order', (req, res) => {
    const body = req.body;
    const out = [];
    for (let i = 0; i < Number(req.query.n || 5); i++) {
      out.push(db.prepare('SELECT * FROM p WHERE name = ? OR id = ?').all(body.name, body.items[i % body.items.length].id).length);
    }
    res.json({ out });
  });
  app.post('/attack', (req, res) => {
    res.json(db.prepare(`SELECT * FROM p WHERE name = '${req.body.name}'`).all());
  });
  const server = app.listen(port, '127.0.0.1');
  process.on('SIGTERM', () => server.close(() => process.exit(0)));
}
