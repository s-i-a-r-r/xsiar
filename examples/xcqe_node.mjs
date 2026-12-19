// Launch the installed Python bridge directly. Supply secrets from the host's credential store.
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

export function xcqe(request, python = 'python') {
  const result = spawnSync(python, ['-m', 'xsiar.xcqe_bridge'], {
    input: JSON.stringify(request), encoding: 'utf8', shell: false,
    maxBuffer: 26 * 1024 * 1024, timeout: 120000
  });
  if (result.error || result.status !== 0) throw new Error('XCQE request failed.');
  return JSON.parse(result.stdout);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  // Use disposable software keys only. The directory and passwords arrive via a trusted pipe.
  const {directory, signerPassword, passwords} = JSON.parse(readFileSync(0, 'utf8'));
  const file = name => readFileSync(join(directory, name)).toString('base64');
  const names = ['a', 'b'];
  const common = {binding: {tenant:'demo',table:'invoice',row:'42',field:'memo',version:1},
                  trust:[file('owner.xverify')]};
  const data = Buffer.from('sample record').toString('base64');
  const {packet} = xcqe({...common, op:'encrypt', data, signer:file('owner.xsign'),
    password:signerPassword, public:names.map(name => file(name + '.xpk'))});
  const opened = xcqe({...common,op:'decrypt',packet,
    private:names.map((name,i)=>({key:file(name+'.xsk'),password:passwords[i]}))});
  if (opened.data !== data) throw new Error('Round trip failed');
  console.log('Node.js verified a context-bound record with every recipient.');
}
