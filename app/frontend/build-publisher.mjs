import {execFileSync} from 'node:child_process';
import {gzipSync} from 'node:zlib';
import {readFileSync, writeFileSync, unlinkSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

const cwd = fileURLToPath(new URL('../', import.meta.url));
for (const arch of ['amd64','arm64']) {
  const path = cwd + 'ppassets/pp-sub-' + arch;
  execFileSync('go', ['build', '-trimpath', '-ldflags=-s -w', '-o', path, './cmd/pp-sub'],
    {cwd, stdio: 'inherit', env: {...process.env, GOOS:'linux', GOARCH:arch, CGO_ENABLED:'0'}});
  writeFileSync(path+'.gz', gzipSync(readFileSync(path)));
  unlinkSync(path);
}
