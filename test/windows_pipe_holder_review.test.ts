import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import {
  encode_helper_frame,
  HELPER_FRAME_CLIENT_CLOSE,
  HELPER_FRAME_CLIENT_OPEN,
  WindowsPipeBroker,
} from '../src/windows_pipe_holder.js';

function make_mock_proc() {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const ev = new EventEmitter() as EventEmitter & {
    stdin: PassThrough;
    stdout: PassThrough;
    stderr: PassThrough;
    kill: () => boolean;
  };
  ev.stdin = stdin;
  ev.stdout = stdout;
  ev.stderr = stderr;
  ev.kill = () => true;
  return ev;
}

function idbuf(id: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(id, 0);
  return b;
}

describe('AG-CR-185 Q2 numbered client close', () => {
  it('ignores a helper close for an older client and does not echo a helper close', async () => {
    const proc = make_mock_proc();
    const broker = new WindowsPipeBroker(
      'C:\\bcm-win-pipe-helper.exe',
      {
        pipe_name: '\\\\.\\pipe\\bcm-c1-chrome-0123456789abcdef0123456789abcdef',
        holder_dir: 'C:\\holder\\browser-companion-mcp\\c1\\chrome',
        token_path: 'C:\\holder\\browser-companion-mcp\\c1\\chrome\\cdp.token',
        token_data: 'a'.repeat(64) + '\n',
        browser_bin: 'C:\\chrome.exe',
        browser_args: ['--remote-debugging-pipe'],
      },
      { spawn_fn: () => proc as never },
    );
    const opened: number[] = [];
    const closed: number[] = [];
    broker.on_client((stream) => {
      const n = opened.length + 1;
      opened.push(n);
      stream.on('close', () => closed.push(n));
      stream.resume();
    });
    const written: Buffer[] = [];
    proc.stdin.on('data', (c: Buffer) => written.push(Buffer.from(c)));

    proc.stdout.write(encode_helper_frame(HELPER_FRAME_CLIENT_OPEN, idbuf(1)));
    await new Promise((r) => setTimeout(r, 20));
    proc.stdout.write(encode_helper_frame(HELPER_FRAME_CLIENT_OPEN, idbuf(2)));
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(opened.length, 2);

    written.length = 0;
    proc.stdout.write(encode_helper_frame(HELPER_FRAME_CLIENT_CLOSE, idbuf(1)));
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(closed.includes(2), false, 'older close must not drop the newer client');

    proc.stdout.write(encode_helper_frame(HELPER_FRAME_CLIENT_CLOSE, idbuf(2)));
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(closed.includes(2), true, 'close for the current client ends it');
    const echoed = Buffer.concat(written);
    assert.equal(echoed.includes(Buffer.from([HELPER_FRAME_CLIENT_CLOSE])), false, 'helper-originated close is not echoed');
    broker.shutdown();
  });
});

describe('AG-CR-185 Q1 token cleanup ownership', () => {
  it('documents that cleanup compares token contents before deleting', async () => {
    const fs = await import('node:fs');
    const src = fs.readFileSync(new URL('../../src/pipe-holder.ts', import.meta.url), 'utf8');
    assert.match(src, /current !== token/);
  });
});