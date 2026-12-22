// A stand-in for npm: node registry.mjs <directory> <port>
// <directory>/latest names the version offered. While <directory>/bad exists, its provenance names another repository.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';

const [, , dir, port] = process.argv;
createServer((req, res) => {
  const v = readFileSync(`${dir}/latest`, 'utf8').trim();
  const file = readFileSync(`${dir}/hostdog-${v}.tgz`);
  const digest = createHash('sha512').update(file).digest();
  const statement = {
    subject: [{ name: `pkg:npm/hostdog@${v}`, digest: { sha512: digest.toString('hex') } }],
    predicate: {
      buildDefinition: { externalParameters: { workflow: { ref: `refs/tags/v${v}`, repository: `https://github.com/${existsSync(`${dir}/bad`) ? 'evil' : 'sycsky'}/hostdog`, path: '.github/workflows/publish.yml' } } },
      runDetails: { builder: { id: 'https://github.com/actions/runner/github-hosted' } },
    },
  };
  const answers = {
    '/hostdog/latest': { version: v, engines: { node: '>=22.13.0' }, dist: { tarball: `http://127.0.0.1:${port}/hostdog/-/hostdog-${v}.tgz`, integrity: `sha512-${digest.toString('base64')}` } },
    [`/-/npm/v1/attestations/hostdog@${v}`]: { attestations: [{ predicateType: 'https://slsa.dev/provenance/v1', bundle: { dsseEnvelope: { payload: Buffer.from(JSON.stringify(statement)).toString('base64') } } }] },
  };
  if (req.url === `/hostdog/-/hostdog-${v}.tgz`) return res.end(file);
  if (!answers[req.url]) res.statusCode = 404;
  res.end(JSON.stringify(answers[req.url] ?? {}));
}).listen(Number(port), '127.0.0.1');
