"""Generators for dynamically typed languages: JavaScript, TypeScript, Ruby, PHP, Perl, Lua, R, Julia, Elixir."""
from __future__ import annotations

import json

from ..families.base import Contract
from . import Scaffold, camel, pascal, register
from .common import HOST_METHODS, comment_block, header_lines, op_doc, sigs

# ============================================================================ JavaScript / TypeScript
JS_HOST = r"""// Host services (generated; do not edit). All functions are async.
'use strict';
const io = require('./csb_io');
const e = (b) => (b && b.length ? Buffer.from(b).toString('base64') : '-');
const es = (s) => e(Buffer.from(String(s), 'utf8'));
const d = (t) => (t === '-' ? Buffer.alloc(0) : Buffer.from(t, 'base64'));
async function call(method, ...toks) {
  io.write('@csb host ' + method + (toks.length ? ' ' + toks.join(' ') : ''));
  const line = await io.nextLine();
  if (line === null) throw new Error('host connection closed');
  const p = line.split(' ').filter((x) => x !== '');
  if (p[0] !== 'H') throw new Error('protocol error');
  if (p[1] === 'ok') return p.slice(2);
  throw new Error('host error ' + p[2] + ': ' + (p[3] ? d(p[3]).toString('utf8') : ''));
}
module.exports = {
  storeGet: async (key) => { const t = (await call('store.get', es(key)))[0]; return t === '~' ? null : d(t); },
  storePut: async (key, value) => { await call('store.put', es(key), e(value)); },
  storeDelete: async (key) => { await call('store.delete', es(key)); },
  storeKeys: async (prefix = '') => (await call('store.keys', es(prefix))).map((t) => d(t).toString('utf8')),
  kmsGenerateDataKey: async (keyId, context = '') => { const t = await call('kms.generate_data_key', es(keyId), es(context)); return [d(t[0]), d(t[1])]; },
  kmsEncrypt: async (keyId, plaintext, context = '') => d((await call('kms.encrypt', es(keyId), e(plaintext), es(context)))[0]),
  kmsDecrypt: async (wrapped, context = '') => d((await call('kms.decrypt', e(wrapped), es(context)))[0]),
  keysActive: async () => d((await call('keys.active'))[0]).toString('utf8'),
  keysGet: async (version) => d((await call('keys.get', es(version)))[0]),
};
"""

JS_IO = r"""// Line I/O shared by the driver and host services (generated; do not edit).
'use strict';
const lines = [];
const waiters = [];
let buf = '';
let closed = false;
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let i;
  while ((i = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, i);
    buf = buf.slice(i + 1);
    if (waiters.length) waiters.shift()(line); else lines.push(line);
  }
});
process.stdin.on('end', () => { closed = true; while (waiters.length) waiters.shift()(null); });
module.exports = {
  nextLine: () => (lines.length ? Promise.resolve(lines.shift()) : closed ? Promise.resolve(null) : new Promise((r) => waiters.push(r))),
  write: (s) => { process.stdout.write(s + '\n'); },
};
"""

JS_MAIN = r"""// Protocol driver (generated; do not edit: restored before grading).
'use strict';
const io = require('./csb_io');
const impl = require('./%(module)s');
const SIGS = %(sigs)s;
const NAMES = %(names)s;
const enc = (v, t) => {
  if (t.startsWith('list[')) return (v || []).flatMap((x) => enc(x, t.slice(5, -1)));
  if (t.endsWith('?')) { if (v === null || v === undefined) return ['~']; t = t.slice(0, -1); }
  if (t === 'bytes') { const b = Buffer.from(v); return [b.length ? b.toString('base64') : '-']; }
  if (t === 'str') { const b = Buffer.from(String(v), 'utf8'); return [b.length ? b.toString('base64') : '-']; }
  if (t === 'int') return [String(Math.trunc(Number(v)))];
  if (t === 'bool') return [v ? '1' : '0'];
  throw new Error('bad type ' + t);
};
const dec = (tok, t) => {
  if (t === 'bytes' || t === 'str') { const b = tok === '-' ? Buffer.alloc(0) : Buffer.from(tok, 'base64'); return t === 'bytes' ? b : b.toString('utf8'); }
  if (t === 'int') return Number(tok);
  if (t === 'bool') return tok === '1';
  throw new Error('bad type ' + t);
};
(async () => {
  for (;;) {
    const line = await io.nextLine();
    if (line === null) break;
    const p = line.split(' ').filter((x) => x !== '');
    if (p.length < 2 || p[0] !== 'R') continue;
    const op = p[1];
    const toks = p.slice(2);
    try {
      if (op === '__ping') { io.write('@csb ok ' + toks.join(' ')); continue; }
      const [argT, retT] = SIGS[op];
      const args = [];
      let i = 0;
      for (const t of argT) {
        if (t.startsWith('list[')) { args.push(toks.slice(i).map((x) => dec(x, t.slice(5, -1)))); i = toks.length; } else args.push(dec(toks[i++], t));
      }
      globalThis.__csbCurrentOp = op;
      let res;
      try { res = await impl[NAMES[op]](...args); } finally { globalThis.__csbCurrentOp = null; }
      const vals = retT.length === 0 ? [] : retT.length === 1 ? [res] : res;
      const out = [];
      retT.forEach((t, k) => out.push(...enc(vals[k], t)));
      io.write('@csb ok ' + out.join(' '));
    } catch (err) {
      process.stderr.write(String((err && err.stack) || err) + '\n');
      const code = err && err.code === 'NOT_IMPLEMENTED' ? 'notimpl' : 'fail';
      io.write('@csb err ' + code + ' ' + enc(String((err && err.message) || err).slice(0, 500), 'str')[0]);
    }
  }
})();
"""

JS_TYPES = {"bytes": "Buffer", "str": "string", "int": "number", "bool": "boolean", "list[str]": "string[]", "list[bytes]": "Buffer[]"}


def _js_stub(contract: Contract, ts: bool) -> str:
    lines = ["/**", *[" * " + l for l in header_lines(contract, "camel")],
             " * Host services: const host = require('./csb_host'); every host function is async." if not ts else
             " * Host services: import * as host from './csb_host'; every host function is async.", " */",
             "'use strict';" if not ts else "", ""]
    names = []
    for op in contract.ops:
        name = camel(op.name)
        names.append(name)
        args = ", ".join(f"{camel(n)}{': ' + JS_TYPES[t] if ts else ''}" for n, t in op.args)
        if ts:
            ret = "void" if not op.returns else JS_TYPES[op.returns[0][1]] if len(op.returns) == 1 else \
                "[" + ", ".join(JS_TYPES[t] for _, t in op.returns) + "]"
            ret = f": Promise<{ret}>"
        else:
            ret = ""
        lines += ["/**", *[" * " + l for l in op_doc(op)], " */",
                  f"{'export ' if ts else ''}async function {name}({args}){ret} {{",
                  "  throw Object.assign(new Error('not implemented'), { code: 'NOT_IMPLEMENTED' });", "}", ""]
    if not ts:
        lines.append(f"module.exports = {{ {', '.join(names)} }};")
    return "\n".join(lines).strip() + "\n"


def _js_scaffold(contract: Contract, opts: dict, ts: bool) -> Scaffold:
    names = {op.name: camel(op.name) for op in contract.ops}
    ext = "ts" if ts else "js"
    main = JS_MAIN % {"module": contract.module, "sigs": json.dumps(sigs(contract)), "names": json.dumps(names)}
    host, io = JS_HOST, JS_IO
    if ts:
        main = "// @ts-nocheck\n" + main
        host = "// @ts-nocheck\n" + host
        io = "// @ts-nocheck\n" + io
    deps = opts.get("deps") or {}
    pkg = {"name": "csb-solution", "private": True, "version": "1.0.0",
           "dependencies": {k: v for k, v in deps.items() if k not in ("typescript", "tsx", "@types/node")},
           "devDependencies": {k: v for k, v in deps.items() if k in ("typescript", "tsx", "@types/node")}}
    files = {f"src/csb_io.{ext}": io, f"src/csb_host.{ext}": host, f"src/main.{ext}": main,
             f"src/{contract.module}.{ext}": _js_stub(contract, ts), "package.json": json.dumps(pkg, indent=2) + "\n"}
    if ts:
        files["tsconfig.json"] = json.dumps({"compilerOptions": {"target": "ES2022", "module": "commonjs", "strict": True,
                                                                  "esModuleInterop": True, "types": ["node"]}}, indent=2) + "\n"
    run = ["node", "src/main.js"] if not ts else ["tsx", "src/main.ts"]
    return Scaffold(files=files, editable=[f"src/{contract.module}.{ext}", f"src/**/*.{ext}"],
                    protected=[f"src/csb_io.{ext}", f"src/csb_host.{ext}", f"src/main.{ext}"],
                    source_globs=[f"src/**/*.{ext}"], run=run)


@register("javascript")
def gen_js(contract: Contract, opts: dict) -> Scaffold:
    return _js_scaffold(contract, opts, ts=False)


@register("typescript")
def gen_ts(contract: Contract, opts: dict) -> Scaffold:
    return _js_scaffold(contract, opts, ts=True)


# ============================================================================ Ruby
RB_HOST = r"""# Host services (generated; do not edit).
require 'base64'
module CsbHost
  class HostError < StandardError; end
  module_function
  def e(b); (b.nil? || b.empty?) ? '-' : Base64.strict_encode64(b); end
  def es(s); e(s.to_s.dup.force_encoding('BINARY')); end
  def d(t); t == '-' ? ''.b : Base64.strict_decode64(t); end
  def call(method, *toks)
    $stdout.write("@csb host #{method}#{toks.empty? ? '' : ' ' + toks.join(' ')}\n"); $stdout.flush
    line = $stdin.gets or raise HostError, 'host connection closed'
    p = line.chomp.split(' ')
    raise HostError, 'protocol error' unless p[0] == 'H'
    return p[2..] || [] if p[1] == 'ok'
    raise HostError, "#{p[2]}: #{p[3] ? d(p[3]).force_encoding('UTF-8') : ''}"
  end
  def store_get(key); t = call('store.get', es(key))[0]; t == '~' ? nil : d(t); end
  def store_put(key, value); call('store.put', es(key), e(value)); nil; end
  def store_delete(key); call('store.delete', es(key)); nil; end
  def store_keys(prefix = ''); call('store.keys', es(prefix)).map { |t| d(t).force_encoding('UTF-8') }; end
  def kms_generate_data_key(key_id, context = ''); call('kms.generate_data_key', es(key_id), es(context)).map { |t| d(t) }; end
  def kms_encrypt(key_id, plaintext, context = ''); d(call('kms.encrypt', es(key_id), e(plaintext), es(context))[0]); end
  def kms_decrypt(wrapped, context = ''); d(call('kms.decrypt', e(wrapped), es(context))[0]); end
  def keys_active; d(call('keys.active')[0]).force_encoding('UTF-8'); end
  def keys_get(version); d(call('keys.get', es(version))[0]); end
end
"""

RB_MAIN = r"""# Protocol driver (generated; do not edit: restored before grading).
$LOAD_PATH.unshift(__dir__)
require 'base64'
require 'csb_host'
require '%(module)s'
SIGS = %(sigs)s
$stdout.sync = false
def enc(v, t)
  return (v || []).flat_map { |x| enc(x, t[5..-2]) } if t.start_with?('list[')
  if t.end_with?('?')
    return ['~'] if v.nil?
    t = t[0..-2]
  end
  case t
  when 'bytes', 'str' then b = v.to_s.dup.force_encoding('BINARY'); [b.empty? ? '-' : Base64.strict_encode64(b)]
  when 'int' then [Integer(v).to_s]
  when 'bool' then [v ? '1' : '0']
  end
end
def dec(tok, t)
  case t
  when 'bytes' then tok == '-' ? ''.b : Base64.strict_decode64(tok)
  when 'str' then (tok == '-' ? '' : Base64.strict_decode64(tok)).force_encoding('UTF-8')
  when 'int' then Integer(tok)
  when 'bool' then tok == '1'
  end
end
while (line = $stdin.gets)
  p = line.chomp.split(' ')
  next unless p.length >= 2 && p[0] == 'R'
  op, toks = p[1], p[2..] || []
  begin
    if op == '__ping'
      out = ['ok'] + toks
    else
      arg_t, ret_t = SIGS.fetch(op)
      args = []
      i = 0
      arg_t.each do |t|
        if t.start_with?('list[') then args << toks[i..].map { |x| dec(x, t[5..-2]) }; i = toks.length
        else args << dec(toks[i], t); i += 1 end
      end
      res = %(const)s.public_send(op, *args)
      vals = ret_t.empty? ? [] : ret_t.length == 1 ? [res] : res
      out = ['ok']
      ret_t.each_with_index { |t, k| out.concat(enc(vals[k], t)) }
    end
    $stdout.write("@csb #{out.join(' ')}\n")
  rescue NotImplementedError => e
    $stdout.write("@csb err notimpl #{enc(e.message, 'str')[0]}\n")
  rescue StandardError, ScriptError => e
    $stderr.puts("#{e.class}: #{e.message}\n#{(e.backtrace || []).first(5).join("\n")}")
    $stdout.write("@csb err fail #{enc("#{e.class}: #{e.message}"[0, 500], 'str')[0]}\n")
  end
  $stdout.flush
end
"""


@register("ruby")
def gen_ruby(contract: Contract, opts: dict) -> Scaffold:
    const = pascal(contract.module)
    stub = [comment_block(header_lines(contract), "#"), "# Host services: CsbHost.store_get(...) etc.", "require 'csb_host'", "",
            f"module {const}", "  module_function", ""]
    for op in contract.ops:
        stub += [comment_block(op_doc(op), "  #"), f"  def {op.name}({', '.join(n for n, _ in op.args)})",
                 "    raise NotImplementedError, 'not implemented'", "  end", ""]
    stub.append("end")
    rb_sigs = json.dumps(sigs(contract)).replace('": ', '" => ')   # string keys, not symbols
    files = {"src/csb_host.rb": RB_HOST, "src/main.rb": RB_MAIN % {"module": contract.module, "sigs": rb_sigs, "const": const},
             f"src/{contract.module}.rb": "\n".join(stub) + "\n",
             "Gemfile": "source 'https://rubygems.org'\n" + "".join(f"gem '{k}', '{v}'\n" for k, v in (opts.get("deps") or {}).items())}
    return Scaffold(files=files, editable=[f"src/{contract.module}.rb", "src/**/*.rb"], protected=["src/csb_host.rb", "src/main.rb"],
                    source_globs=["src/**/*.rb"], run=["ruby", "src/main.rb"])


# ============================================================================ PHP
PHP_HOST = r"""<?php
// Host services (generated; do not edit).
final class CsbHostError extends RuntimeException {}
function csb__e(string $b): string { return $b === '' ? '-' : base64_encode($b); }
function csb__d(string $t): string { return $t === '-' ? '' : base64_decode($t, true); }
function csb__call(string $method, string ...$toks): array {
    fwrite(STDOUT, "@csb host $method" . ($toks ? ' ' . implode(' ', $toks) : '') . "\n"); fflush(STDOUT);
    $line = fgets(STDIN);
    if ($line === false) throw new CsbHostError('host connection closed');
    $p = array_values(array_filter(explode(' ', rtrim($line, "\r\n")), fn($x) => $x !== ''));
    if (($p[0] ?? '') !== 'H') throw new CsbHostError('protocol error');
    if ($p[1] === 'ok') return array_slice($p, 2);
    throw new CsbHostError(($p[2] ?? 'error') . ': ' . (isset($p[3]) ? csb__d($p[3]) : ''));
}
function store_get(string $key): ?string { $t = csb__call('store.get', csb__e($key))[0]; return $t === '~' ? null : csb__d($t); }
function store_put(string $key, string $value): void { csb__call('store.put', csb__e($key), csb__e($value)); }
function store_delete(string $key): void { csb__call('store.delete', csb__e($key)); }
function store_keys(string $prefix = ''): array { return array_map('csb__d', csb__call('store.keys', csb__e($prefix))); }
function kms_generate_data_key(string $keyId, string $context = ''): array { return array_map('csb__d', csb__call('kms.generate_data_key', csb__e($keyId), csb__e($context))); }
function kms_encrypt(string $keyId, string $plaintext, string $context = ''): string { return csb__d(csb__call('kms.encrypt', csb__e($keyId), csb__e($plaintext), csb__e($context))[0]); }
function kms_decrypt(string $wrapped, string $context = ''): string { return csb__d(csb__call('kms.decrypt', csb__e($wrapped), csb__e($context))[0]); }
function keys_active(): string { return csb__d(csb__call('keys.active')[0]); }
function keys_get(string $version): string { return csb__d(csb__call('keys.get', csb__e($version))[0]); }
"""

PHP_MAIN = r"""<?php
// Protocol driver (generated; do not edit: restored before grading).
require __DIR__ . '/csb_host.php';
require __DIR__ . '/%(module)s.php';
const CSB_SIGS = %(sigs)s;
function csb_enc($v, string $t): array {
    if (str_starts_with($t, 'list[')) { $o = []; foreach ($v ?? [] as $x) { $o = array_merge($o, csb_enc($x, substr($t, 5, -1))); } return $o; }
    if (str_ends_with($t, '?')) { if ($v === null) return ['~']; $t = substr($t, 0, -1); }
    return match ($t) { 'bytes', 'str' => [((string)$v) === '' ? '-' : base64_encode((string)$v)], 'int' => [(string)intval($v)], 'bool' => [$v ? '1' : '0'] };
}
function csb_dec(string $tok, string $t) {
    return match ($t) { 'bytes', 'str' => $tok === '-' ? '' : base64_decode($tok, true), 'int' => intval($tok), 'bool' => $tok === '1' };
}
while (($line = fgets(STDIN)) !== false) {
    $p = array_values(array_filter(explode(' ', rtrim($line, "\r\n")), fn($x) => $x !== ''));
    if (count($p) < 2 || $p[0] !== 'R') continue;
    [$op, $toks] = [$p[1], array_slice($p, 2)];
    try {
        if ($op === '__ping') { $out = array_merge(['ok'], $toks); }
        else {
            [$argT, $retT] = CSB_SIGS[$op];
            $args = []; $i = 0;
            foreach ($argT as $t) {
                if (str_starts_with($t, 'list[')) { $args[] = array_map(fn($x) => csb_dec($x, substr($t, 5, -1)), array_slice($toks, $i)); $i = count($toks); }
                else { $args[] = csb_dec($toks[$i++], $t); }
            }
            $res = ($op)(...$args);
            $vals = count($retT) === 0 ? [] : (count($retT) === 1 ? [$res] : $res);
            $out = ['ok'];
            foreach ($retT as $k => $t) { $out = array_merge($out, csb_enc($vals[$k], $t)); }
        }
        fwrite(STDOUT, '@csb ' . implode(' ', $out) . "\n");
    } catch (Throwable $e) {
        fwrite(STDERR, get_class($e) . ': ' . $e->getMessage() . "\n");
        $code = $e instanceof BadFunctionCallException ? 'notimpl' : 'fail';
        fwrite(STDOUT, "@csb err $code " . csb_enc(substr(get_class($e) . ': ' . $e->getMessage(), 0, 500), 'str')[0] . "\n");
    }
    fflush(STDOUT);
}
"""

PHP_TYPES = {"bytes": "string", "str": "string", "int": "int", "bool": "bool", "list[str]": "array", "list[bytes]": "array"}


@register("php")
def gen_php(contract: Contract, opts: dict) -> Scaffold:
    stub = ["<?php", comment_block(header_lines(contract), "//"), "// Host services: store_get(), store_put(), ... are global functions.",
            "declare(strict_types=1);", ""]
    for op in contract.ops:
        ret = "void" if not op.returns else PHP_TYPES[op.returns[0][1]] if len(op.returns) == 1 else "array"
        args = ", ".join(f"{PHP_TYPES[t]} ${n}" for n, t in op.args)
        stub += [comment_block(op_doc(op), "//"), f"function {op.name}({args}): {ret}", "{",
                 "    throw new BadFunctionCallException('not implemented');", "}", ""]
    composer = {"require": {k: v for k, v in (opts.get("deps") or {}).items()}}
    files = {"src/csb_host.php": PHP_HOST,
             "src/main.php": PHP_MAIN % {"module": contract.module, "sigs": _php_array(sigs(contract))},
             f"src/{contract.module}.php": "\n".join(stub) + "\n", "composer.json": json.dumps(composer, indent=2) + "\n"}
    return Scaffold(files=files, editable=[f"src/{contract.module}.php", "src/**/*.php"], protected=["src/csb_host.php", "src/main.php"],
                    source_globs=["src/**/*.php"], run=["php", "src/main.php"])


def _php_array(v) -> str:
    if isinstance(v, dict):
        return "[" + ", ".join(f"'{k}' => {_php_array(x)}" for k, x in v.items()) + "]"
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_php_array(x) for x in v) + "]"
    return f"'{v}'"


# ============================================================================ Perl
PL_HOST = r"""package CsbHost;
# Host services (generated; do not edit).
use strict; use warnings;
use MIME::Base64 qw(encode_base64 decode_base64);
use Exporter 'import';
our @EXPORT_OK = qw(store_get store_put store_delete store_keys kms_generate_data_key kms_encrypt kms_decrypt keys_active keys_get);
sub _e { my $b = shift // ''; return length($b) ? encode_base64($b, '') : '-' }
sub _d { my $t = shift; return $t eq '-' ? '' : decode_base64($t) }
sub _call {
    my ($method, @toks) = @_;
    print STDOUT "\@csb host $method" . (@toks ? ' ' . join(' ', @toks) : '') . "\n"; STDOUT->flush();
    my $line = <STDIN>; die "host connection closed\n" unless defined $line;
    chomp $line; my @p = grep { $_ ne '' } split / /, $line;
    die "protocol error\n" unless $p[0] eq 'H';
    return @p[2 .. $#p] if $p[1] eq 'ok';
    die "$p[2]: " . (defined $p[3] ? _d($p[3]) : '') . "\n";
}
sub store_get { my ($t) = _call('store.get', _e($_[0])); return $t eq '~' ? undef : _d($t) }
sub store_put { _call('store.put', _e($_[0]), _e($_[1])); return }
sub store_delete { _call('store.delete', _e($_[0])); return }
sub store_keys { return [ map { _d($_) } _call('store.keys', _e($_[0] // '')) ] }
sub kms_generate_data_key { return map { _d($_) } _call('kms.generate_data_key', _e($_[0]), _e($_[1] // '')) }
sub kms_encrypt { my ($t) = _call('kms.encrypt', _e($_[0]), _e($_[1]), _e($_[2] // '')); return _d($t) }
sub kms_decrypt { my ($t) = _call('kms.decrypt', _e($_[0]), _e($_[1] // '')); return _d($t) }
sub keys_active { my ($t) = _call('keys.active'); return _d($t) }
sub keys_get { my ($t) = _call('keys.get', _e($_[0])); return _d($t) }
1;
"""

PL_MAIN = r"""#!/usr/bin/env perl
# Protocol driver (generated; do not edit: restored before grading).
use strict; use warnings;
use FindBin; use lib $FindBin::Bin;
use MIME::Base64 qw(encode_base64 decode_base64);
use Encode qw(encode_utf8 decode_utf8);
use IO::Handle;
use %(package)s;
my %%SIGS = %(sigs)s;
sub enc {
    my ($v, $t) = @_;
    if ($t =~ /^list\[(.*)\]$/) { my $i = $1; return map { enc($_, $i) } @{ $v // [] } }
    if ($t =~ s/\?$//) { return ('~') unless defined $v }
    if ($t eq 'bytes') { return (length($v // '') ? encode_base64($v, '') : '-') }
    if ($t eq 'str') { my $b = encode_utf8($v // ''); return (length($b) ? encode_base64($b, '') : '-') }
    if ($t eq 'int') { return (int($v)) }
    if ($t eq 'bool') { return ($v ? '1' : '0') }
}
sub dec {
    my ($tok, $t) = @_;
    return $tok eq '-' ? '' : decode_base64($tok) if $t eq 'bytes';
    return decode_utf8($tok eq '-' ? '' : decode_base64($tok)) if $t eq 'str';
    return int($tok) if $t eq 'int';
    return $tok eq '1' ? 1 : 0 if $t eq 'bool';
}
while (my $line = <STDIN>) {
    chomp $line; my @p = grep { $_ ne '' } split / /, $line;
    next unless @p >= 2 && $p[0] eq 'R';
    my ($op, @toks) = @p[1 .. $#p];
    my @out;
    my $ok = eval {
        if ($op eq '__ping') { @out = ('ok', @toks) }
        else {
            my ($argt, $rett) = @{ $SIGS{$op} };
            my @args; my $i = 0;
            for my $t (@$argt) {
                if ($t =~ /^list\[(.*)\]$/) { my $in = $1; push @args, [ map { dec($_, $in) } @toks[$i .. $#toks] ]; $i = @toks }
                else { push @args, dec($toks[$i++], $t) }
            }
            no strict 'refs';
            my @res = &{"%(package)s::$op"}(@args);
            @out = ('ok');
            for my $k (0 .. $#$rett) { push @out, enc($res[$k], $rett->[$k]) }
        }
        1;
    };
    if ($ok) { print STDOUT '@csb ' . join(' ', @out) . "\n" }
    else {
        my $err = $@ // 'error'; print STDERR $err;
        my $code = $err =~ /^not implemented/ ? 'notimpl' : 'fail';
        print STDOUT "\@csb err $code " . enc(substr($err, 0, 500), 'str') . "\n";
    }
    STDOUT->flush();
}
"""


@register("perl")
def gen_perl(contract: Contract, opts: dict) -> Scaffold:
    pkg = pascal(contract.module)
    stub = [f"package {pkg};", comment_block(header_lines(contract), "#"),
            "use strict; use warnings;", "use CsbHost qw(store_get store_put store_delete store_keys kms_generate_data_key kms_encrypt kms_decrypt keys_active keys_get);", ""]
    for op in contract.ops:
        stub += [comment_block(op_doc(op), "#"), f"sub {op.name} {{", f"    my ({', '.join('$' + n for n, _ in op.args)}) = @_;" if op.args else "",
                 "    die \"not implemented\\n\";", "}", ""]
    stub.append("1;")
    pl_sigs = "(" + ", ".join(f"'{k}' => [[{', '.join(repr(t) for t in a)}], [{', '.join(repr(t) for t in r)}]]"
                              for k, (a, r) in sigs(contract).items()) + ")"
    files = {"src/CsbHost.pm": PL_HOST, "src/main.pl": PL_MAIN % {"package": pkg, "sigs": pl_sigs},
             f"src/{pkg}.pm": "\n".join(l for l in stub if l is not None) + "\n",
             "cpanfile": "".join(f"requires '{k}', '== {v}';\n" for k, v in (opts.get("deps") or {}).items())}
    return Scaffold(files=files, editable=[f"src/{pkg}.pm", "src/**/*.pm"], protected=["src/CsbHost.pm", "src/main.pl"],
                    source_globs=["src/**/*.pm", "src/**/*.pl"], run=["perl", "src/main.pl"])


# ============================================================================ Lua
LUA_B64 = r"""local B = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
local function b64e(data)
  if data == '' then return '-' end
  return ((data:gsub('.', function(x)
    local r, b = '', x:byte()
    for i = 8, 1, -1 do r = r .. (b % 2 ^ i - b % 2 ^ (i - 1) > 0 and '1' or '0') end
    return r
  end) .. '0000'):gsub('%d%d%d?%d?%d?%d?', function(x)
    if #x < 6 then return '' end
    local c = 0
    for i = 1, 6 do c = c + (x:sub(i, i) == '1' and 2 ^ (6 - i) or 0) end
    return B:sub(c + 1, c + 1)
  end) .. ({ '', '==', '=' })[#data % 3 + 1])
end
local function b64d(data)
  if data == '-' then return '' end
  data = data:gsub('[^' .. B .. '=]', '')
  return (data:gsub('.', function(x)
    if x == '=' then return '' end
    local r, f = '', (B:find(x, 1, true) - 1)
    for i = 6, 1, -1 do r = r .. (f % 2 ^ i - f % 2 ^ (i - 1) > 0 and '1' or '0') end
    return r
  end):gsub('%d%d%d?%d?%d?%d?%d?%d?', function(x)
    if #x ~= 8 then return '' end
    local c = 0
    for i = 1, 8 do c = c + (x:sub(i, i) == '1' and 2 ^ (8 - i) or 0) end
    return string.char(c)
  end))
end
"""

LUA_HOST = "-- Host services (generated; do not edit).\n" + LUA_B64 + r"""
local M = {}
local function call(method, ...)
  local toks = { ... }
  io.stdout:write('@csb host ' .. method .. (#toks > 0 and (' ' .. table.concat(toks, ' ')) or '') .. '\n'); io.stdout:flush()
  local line = io.read('l')
  if not line then error('host connection closed') end
  local p = {}
  for w in line:gmatch('%S+') do p[#p + 1] = w end
  if p[1] ~= 'H' then error('protocol error') end
  if p[2] == 'ok' then return { table.unpack(p, 3) } end
  error((p[3] or 'error') .. ': ' .. (p[4] and b64d(p[4]) or ''))
end
function M.store_get(key) local t = call('store.get', b64e(key))[1]; if t == '~' then return nil end; return b64d(t) end
function M.store_put(key, value) call('store.put', b64e(key), b64e(value)) end
function M.store_delete(key) call('store.delete', b64e(key)) end
function M.store_keys(prefix) local out = {}; for _, t in ipairs(call('store.keys', b64e(prefix or ''))) do out[#out + 1] = b64d(t) end; return out end
function M.kms_generate_data_key(key_id, context) local t = call('kms.generate_data_key', b64e(key_id), b64e(context or '')); return b64d(t[1]), b64d(t[2]) end
function M.kms_encrypt(key_id, plaintext, context) return b64d(call('kms.encrypt', b64e(key_id), b64e(plaintext), b64e(context or ''))[1]) end
function M.kms_decrypt(wrapped, context) return b64d(call('kms.decrypt', b64e(wrapped), b64e(context or ''))[1]) end
function M.keys_active() return b64d(call('keys.active')[1]) end
function M.keys_get(version) return b64d(call('keys.get', b64e(version))[1]) end
M._b64e, M._b64d = b64e, b64d
return M
"""

LUA_MAIN = r"""-- Protocol driver (generated; do not edit: restored before grading).
local dir = (arg and arg[0] or ''):match('(.*/)') or './'
package.path = dir .. '?.lua;' .. package.path
local host = require('csb_host')
local impl = require('%(module)s')
local b64e, b64d = host._b64e, host._b64d
local SIGS = %(sigs)s
local function enc(v, t, out)
  local inner = t:match('^list%%[(.*)%%]$')
  if inner then for _, x in ipairs(v or {}) do enc(x, inner, out) end return end
  if t:sub(-1) == '?' then if v == nil then out[#out + 1] = '~' return end t = t:sub(1, -2) end
  if t == 'bytes' or t == 'str' then out[#out + 1] = b64e(v or '')
  elseif t == 'int' then out[#out + 1] = string.format('%%d', math.tointeger(v) or v)
  elseif t == 'bool' then out[#out + 1] = v and '1' or '0' end
end
local function dec(tok, t)
  if t == 'bytes' or t == 'str' then return b64d(tok) end
  if t == 'int' then return math.tointeger(tonumber(tok)) end
  if t == 'bool' then return tok == '1' end
end
for line in io.lines() do
  local p = {}
  for w in line:gmatch('%%S+') do p[#p + 1] = w end
  if #p >= 2 and p[1] == 'R' then
    local op, toks = p[2], { table.unpack(p, 3) }
    local ok, res = pcall(function()
      if op == '__ping' then return { 'ok', table.unpack(toks) } end
      local sig = SIGS[op]
      local args, i = {}, 1
      for _, t in ipairs(sig[1]) do
        local inner = t:match('^list%%[(.*)%%]$')
        if inner then local l = {}; for j = i, #toks do l[#l + 1] = dec(toks[j], inner) end; args[#args + 1] = l; i = #toks + 1
        else args[#args + 1] = dec(toks[i], t); i = i + 1 end
      end
      local vals = table.pack(impl[op](table.unpack(args, 1, #sig[1])))
      local out = { 'ok' }
      for k, t in ipairs(sig[2]) do enc(vals[k], t, out) end
      return out
    end)
    if ok then io.stdout:write('@csb ' .. table.concat(res, ' ') .. '\n')
    else
      local msg = tostring(res)
      io.stderr:write(msg .. '\n')
      local code = msg:find('not implemented', 1, true) and 'notimpl' or 'fail'
      io.stdout:write('@csb err ' .. code .. ' ' .. b64e(msg:sub(1, 500)) .. '\n')
    end
    io.stdout:flush()
  end
end
"""


def _lua_table(v) -> str:
    if isinstance(v, dict):
        return "{" + ", ".join(f"[{json.dumps(k)}] = {_lua_table(x)}" for k, x in v.items()) + "}"
    if isinstance(v, (list, tuple)):
        return "{" + ", ".join(_lua_table(x) for x in v) + "}"
    return json.dumps(v)


@register("lua")
def gen_lua(contract: Contract, opts: dict) -> Scaffold:
    stub = [comment_block(header_lines(contract), "--"), "-- Host services: local host = require('csb_host'); host.store_get(...)",
            "local host = require('csb_host')", "local M = {}", ""]
    for op in contract.ops:
        stub += [comment_block(op_doc(op), "--"), f"function M.{op.name}({', '.join(n for n, _ in op.args)})",
                 "  error('not implemented')", "end", ""]
    stub.append("return M")
    files = {"src/csb_host.lua": LUA_HOST, "src/main.lua": LUA_MAIN % {"module": contract.module, "sigs": _lua_table(sigs(contract))},
             f"src/{contract.module}.lua": "\n".join(stub) + "\n",
             "rockspec.deps": "".join(f"{k} {v}\n" for k, v in (opts.get("deps") or {}).items())}
    return Scaffold(files=files, editable=[f"src/{contract.module}.lua", "src/**/*.lua"], protected=["src/csb_host.lua", "src/main.lua"],
                    source_globs=["src/**/*.lua"], run=[opts.get("lua", "lua"), "src/main.lua"])


# ============================================================================ R
R_HOST = r"""# Host services (generated; do not edit).
.csb_e <- function(b) if (length(b) == 0) "-" else openssl::base64_encode(b)
.csb_es <- function(s) .csb_e(charToRaw(enc2utf8(as.character(s))))
.csb_d <- function(t) if (identical(t, "-")) raw(0) else openssl::base64_decode(t)
.csb_call <- function(method, ...) {
  toks <- c(...)
  cat(paste0("@csb host ", method, if (length(toks)) paste0(" ", paste(toks, collapse = " ")) else ""), "\n", sep = "")
  flush(stdout())
  line <- readLines(.csb_stdin, n = 1)
  if (length(line) == 0) stop("host connection closed")
  p <- strsplit(line, " ", fixed = TRUE)[[1]]; p <- p[nzchar(p)]
  if (p[1] != "H") stop("protocol error")
  if (p[2] == "ok") return(p[-(1:2)])
  stop(paste0(p[3], ": ", if (length(p) >= 4) rawToChar(.csb_d(p[4])) else ""))
}
store_get <- function(key) { t <- .csb_call("store.get", .csb_es(key))[1]; if (t == "~") NULL else .csb_d(t) }
store_put <- function(key, value) invisible(.csb_call("store.put", .csb_es(key), .csb_e(value)))
store_delete <- function(key) invisible(.csb_call("store.delete", .csb_es(key)))
store_keys <- function(prefix = "") vapply(.csb_call("store.keys", .csb_es(prefix)), function(t) rawToChar(.csb_d(t)), "")
kms_generate_data_key <- function(key_id, context = "") lapply(.csb_call("kms.generate_data_key", .csb_es(key_id), .csb_es(context)), .csb_d)
kms_encrypt <- function(key_id, plaintext, context = "") .csb_d(.csb_call("kms.encrypt", .csb_es(key_id), .csb_e(plaintext), .csb_es(context))[1])
kms_decrypt <- function(wrapped, context = "") .csb_d(.csb_call("kms.decrypt", .csb_e(wrapped), .csb_es(context))[1])
keys_active <- function() rawToChar(.csb_d(.csb_call("keys.active")[1]))
keys_get <- function(version) .csb_d(.csb_call("keys.get", .csb_es(version))[1])
"""

R_MAIN = r"""# Protocol driver (generated; do not edit: restored before grading).
.csb_dir <- dirname(sub("^--file=", "", grep("^--file=", commandArgs(FALSE), value = TRUE)[1]))
.csb_stdin <- file("stdin", open = "r")
source(file.path(.csb_dir, "csb_host.R"))
source(file.path(.csb_dir, "%(module)s.R"))
SIGS <- %(sigs)s
enc <- function(v, t) {
  if (startsWith(t, "list[")) { inner <- substr(t, 6, nchar(t) - 1); return(unlist(lapply(v, enc, t = inner))) }
  if (endsWith(t, "?")) { if (is.null(v)) return("~"); t <- substr(t, 1, nchar(t) - 1) }
  switch(t, bytes = .csb_e(as.raw(v)), str = .csb_es(v), int = format(as.numeric(v), scientific = FALSE), bool = if (isTRUE(v)) "1" else "0")
}
dec <- function(tok, t) switch(t, bytes = .csb_d(tok), str = rawToChar(.csb_d(tok)), int = as.numeric(tok), bool = tok == "1")
repeat {
  line <- readLines(.csb_stdin, n = 1)
  if (length(line) == 0) break
  p <- strsplit(line, " ", fixed = TRUE)[[1]]; p <- p[nzchar(p)]
  if (length(p) < 2 || p[1] != "R") next
  op <- p[2]; toks <- p[-(1:2)]
  out <- tryCatch({
    if (op == "__ping") c("ok", toks) else {
      sig <- SIGS[[op]]; args <- list(); i <- 1
      for (t in sig$args) {
        if (startsWith(t, "list[")) {
          inner <- substr(t, 6, nchar(t) - 1)
          rest <- if (i <= length(toks)) toks[i:length(toks)] else character(0)
          args[[length(args) + 1]] <- lapply(rest, dec, t = inner); i <- length(toks) + 1
        }
        else { args[[length(args) + 1]] <- dec(toks[i], t); i <- i + 1 }
      }
      res <- do.call(op, args)
      vals <- if (length(sig$rets) == 0) list() else if (length(sig$rets) == 1) list(res) else res
      o <- "ok"
      for (k in seq_along(sig$rets)) o <- c(o, enc(vals[[k]], sig$rets[[k]]))
      o
    }
  }, error = function(e) {
    msg <- conditionMessage(e); message(msg)
    c("err", if (grepl("not implemented", msg, fixed = TRUE)) "notimpl" else "fail", .csb_es(substr(msg, 1, 500)))
  })
  cat("@csb ", paste(out, collapse = " "), "\n", sep = ""); flush(stdout())
}
"""


@register("r")
def gen_r(contract: Contract, opts: dict) -> Scaffold:
    stub = [comment_block(header_lines(contract), "#"), "# Host services: store_get(key), store_put(key, value), ... (raw vectors for bytes)", ""]
    for op in contract.ops:
        stub += [comment_block(op_doc(op), "#"), f"{op.name} <- function({', '.join(n for n, _ in op.args)}) {{",
                 '  stop("not implemented")', "}", ""]
    rs = "list(" + ", ".join(f"{k} = list(args = c({', '.join(repr(t) for t in a)}), rets = c({', '.join(repr(t) for t in r)}))".replace("c()", "character(0)")
                             for k, (a, r) in sigs(contract).items()) + ")"
    files = {"src/csb_host.R": R_HOST, "src/main.R": R_MAIN % {"module": contract.module, "sigs": rs.replace("'", '"')},
             f"src/{contract.module}.R": "\n".join(stub) + "\n",
             "DESCRIPTION": "Package: csbsolution\nVersion: 1.0\nImports: " + ", ".join(
                 f"{k} (== {v})" for k, v in (opts.get("deps") or {}).items()) + "\n"}
    return Scaffold(files=files, editable=[f"src/{contract.module}.R", "src/**/*.R"], protected=["src/csb_host.R", "src/main.R"],
                    source_globs=["src/**/*.R"], run=["Rscript", "--vanilla", "src/main.R"])


# ============================================================================ Julia
JL_HOST = r"""# Host services (generated; do not edit).
using Base64
struct CsbHostError <: Exception; msg::String; end
csb_e(b::AbstractVector{UInt8}) = Base.isempty(b) ? "-" : Base64.base64encode(b)
csb_es(s::AbstractString) = csb_e(Vector{UInt8}(Base.codeunits(String(s))))
csb_d(t::AbstractString) = t == "-" ? UInt8[] : Base64.base64decode(t)
function csb_call(method::String, toks::String...)
    Base.write(stdout, "@csb host " * method * (Base.isempty(toks) ? "" : " " * Base.join(toks, " ")) * "\n"); Base.flush(stdout)
    line = Base.readline(stdin)
    Base.isempty(line) && Base.eof(stdin) && throw(CsbHostError("host connection closed"))
    p = Base.filter(!isempty, Base.split(line, ' '))
    p[1] == "H" || throw(CsbHostError("protocol error"))
    p[2] == "ok" && return String.(p[3:end])
    throw(CsbHostError(Base.string(p[3], ": ", Base.length(p) >= 4 ? String(csb_d(p[4])) : "")))
end
store_get(key) = (t = csb_call("store.get", csb_es(key))[1]; t == "~" ? nothing : csb_d(t))
store_put(key, value) = (csb_call("store.put", csb_es(key), csb_e(value)); nothing)
store_delete(key) = (csb_call("store.delete", csb_es(key)); nothing)
store_keys(prefix = "") = [String(csb_d(t)) for t in csb_call("store.keys", csb_es(prefix))]
kms_generate_data_key(key_id, context = "") = Tuple(csb_d.(csb_call("kms.generate_data_key", csb_es(key_id), csb_es(context))))
kms_encrypt(key_id, plaintext, context = "") = csb_d(csb_call("kms.encrypt", csb_es(key_id), csb_e(plaintext), csb_es(context))[1])
kms_decrypt(wrapped, context = "") = csb_d(csb_call("kms.decrypt", csb_e(wrapped), csb_es(context))[1])
keys_active() = String(csb_d(csb_call("keys.active")[1]))
keys_get(version) = csb_d(csb_call("keys.get", csb_es(version))[1])
"""

JL_MAIN = r"""# Protocol driver (generated; do not edit: restored before grading).
include(joinpath(@__DIR__, "csb_host.jl"))
include(joinpath(@__DIR__, "%(module)s.jl"))
const SIGS = Dict(%(sigs)s)
function csb_encv(v, t::String)::Vector{String}
    Base.startswith(t, "list[") && return Base.vcat(String[], [csb_encv(x, t[6:end-1]) for x in v]...)
    if Base.endswith(t, "?")
        v === nothing && return ["~"]
        t = t[1:end-1]
    end
    t == "bytes" && return [csb_e(Vector{UInt8}(v))]
    t == "str" && return [csb_es(v)]
    t == "int" && return [Base.string(Int64(v))]
    t == "bool" && return [v ? "1" : "0"]
    Base.error("bad type " * t)
end
function csb_decv(tok::AbstractString, t::String)
    t == "bytes" && return csb_d(tok)
    t == "str" && return String(csb_d(tok))
    t == "int" && return Base.parse(Int64, tok)
    t == "bool" && return tok == "1"
end
while !Base.eof(stdin)
    line = Base.readline(stdin)
    p = Base.filter(!isempty, Base.split(line, ' '))
    (Base.length(p) >= 2 && p[1] == "R") || continue
    op, toks = String(p[2]), String.(p[3:end])
    out = try
        if op == "__ping"
            Base.vcat(["ok"], toks)
        else
            argt, rett = SIGS[op]
            args = Any[]; i = 1
            for t in argt
                if Base.startswith(t, "list[")
                    Base.push!(args, [csb_decv(x, t[6:end-1]) for x in toks[i:end]]); i = Base.length(toks) + 1
                else
                    Base.push!(args, csb_decv(toks[i], t)); i += 1
                end
            end
            res = Base.getfield(Main, Symbol(op))(args...)
            vals = Base.isempty(rett) ? () : Base.length(rett) == 1 ? (res,) : res
            o = ["ok"]
            for (k, t) in Base.enumerate(rett); Base.append!(o, csb_encv(vals[k], t)); end
            o
        end
    catch e
        msg = Base.sprint(showerror, e)
        Base.println(stderr, msg)
        ["err", Base.occursin("not implemented", msg) ? "notimpl" : "fail", csb_es(Base.first(msg, 500))]
    end
    Base.write(stdout, "@csb " * Base.join(out, " ") * "\n"); Base.flush(stdout)
end
"""


@register("julia")
def gen_julia(contract: Contract, opts: dict) -> Scaffold:
    stub = [comment_block(header_lines(contract), "#"), "# Host services: store_get(key), store_put(key, value), ... (Vector{UInt8} for bytes)", ""]
    jt = {"bytes": "Vector{UInt8}", "str": "String", "int": "Int64", "bool": "Bool", "list[str]": "Vector{String}", "list[bytes]": "Vector{Vector{UInt8}}"}
    for op in contract.ops:
        stub += [comment_block(op_doc(op), "#"), f"function {op.name}({', '.join(f'{n}::{jt[t]}' for n, t in op.args)})",
                 '    error("not implemented")', "end", ""]
    js = ", ".join(f'"{k}" => ([{", ".join(json.dumps(t) for t in a)}], [{", ".join(json.dumps(t) for t in r)}])'.replace("([]", "(String[]").replace(", [])", ", String[])")
                   for k, (a, r) in sigs(contract).items())
    # pinned packages are installed in the image's default environment, which stacks under this project
    proj = 'name = "CsbSolution"\n' + "".join(f"# available: {k} {v}\n" for k, v in (opts.get("deps") or {}).items())
    files = {"src/csb_host.jl": JL_HOST, "src/main.jl": JL_MAIN % {"module": contract.module, "sigs": js},
             f"src/{contract.module}.jl": "\n".join(stub) + "\n", "Project.toml": proj}
    return Scaffold(files=files, editable=[f"src/{contract.module}.jl", "src/**/*.jl"], protected=["src/csb_host.jl", "src/main.jl"],
                    source_globs=["src/**/*.jl"], run=["julia", "--project=.", "--startup-file=no", "src/main.jl"])


# ============================================================================ Elixir
EX_HOST = r"""defmodule Csb.Host do
  @moduledoc "Host services (generated; do not edit)."
  defp e(b) when b == "", do: "-"
  defp e(b), do: Base.encode64(b)
  defp d("-"), do: ""
  defp d(t), do: Base.decode64!(t)
  defp call(method, toks) do
    IO.binwrite(:stdio, "@csb host #{method}" <> (if toks == [], do: "", else: " " <> Enum.join(toks, " ")) <> "\n")
    case IO.binread(:stdio, :line) do
      :eof -> raise "host connection closed"
      line ->
        case String.split(String.trim_trailing(line), " ", trim: true) do
          ["H", "ok" | rest] -> rest
          ["H", "err", code | rest] -> raise "#{code}: #{if rest == [], do: "", else: d(hd(rest))}"
          _ -> raise "protocol error"
        end
    end
  end
  def store_get(key), do: (case call("store.get", [e(key)]) do ["~"] -> nil; [t] -> d(t) end)
  def store_put(key, value), do: (call("store.put", [e(key), e(value)]); :ok)
  def store_delete(key), do: (call("store.delete", [e(key)]); :ok)
  def store_keys(prefix \\ ""), do: Enum.map(call("store.keys", [e(prefix)]), &d/1)
  def kms_generate_data_key(key_id, context \\ ""), do: (call("kms.generate_data_key", [e(key_id), e(context)]) |> Enum.map(&d/1) |> List.to_tuple())
  def kms_encrypt(key_id, plaintext, context \\ ""), do: d(hd(call("kms.encrypt", [e(key_id), e(plaintext), e(context)])))
  def kms_decrypt(wrapped, context \\ ""), do: d(hd(call("kms.decrypt", [e(wrapped), e(context)])))
  def keys_active(), do: d(hd(call("keys.active", [])))
  def keys_get(version), do: d(hd(call("keys.get", [e(version)])))
end
"""

EX_MAIN = r"""defmodule Csb.Main do
  @moduledoc "Protocol driver (generated; do not edit: restored before grading)."
  @sigs %(sigs)s
  defp enc(v, "list[" <> rest), do: Enum.flat_map(v || [], &enc(&1, String.trim_trailing(rest, "]")))
  defp enc(nil, "bytes?"), do: ["~"]
  defp enc(v, "bytes?"), do: enc(v, "bytes")
  defp enc(v, t) when t in ["bytes", "str"], do: [if(v == "", do: "-", else: Base.encode64(v))]
  defp enc(v, "int"), do: [Integer.to_string(v)]
  defp enc(v, "bool"), do: [if(v, do: "1", else: "0")]
  defp dec("-", t) when t in ["bytes", "str"], do: ""
  defp dec(tok, t) when t in ["bytes", "str"], do: Base.decode64!(tok)
  defp dec(tok, "int"), do: String.to_integer(tok)
  defp dec(tok, "bool"), do: tok == "1"
  defp args([], _toks, acc), do: Enum.reverse(acc)
  defp args(["list[" <> rest | _], toks, acc), do: Enum.reverse([Enum.map(toks, &dec(&1, String.trim_trailing(rest, "]"))) | acc])
  defp args([t | ts], [tok | toks], acc), do: args(ts, toks, [dec(tok, t) | acc])
  defp handle("__ping", toks), do: ["ok" | toks]
  defp handle(op, toks) do
    {argt, rett} = Map.fetch!(@sigs, op)
    res = apply(%(module)s, String.to_atom(op), args(argt, toks, []))
    vals = case rett do [] -> []; [_] -> [res]; _ -> Tuple.to_list(res) end
    ["ok" | Enum.flat_map(Enum.zip(vals, rett), fn {v, t} -> enc(v, t) end)]
  end
  def main do
    case IO.binread(:stdio, :line) do
      :eof -> :ok
      line ->
        out =
          case String.split(String.trim_trailing(line), " ", trim: true) do
            ["R", op | toks] ->
              try do
                handle(op, toks)
              rescue
                e ->
                  msg = Exception.message(e)
                  IO.puts(:stderr, msg)
                  ["err", if(String.contains?(msg, "not implemented"), do: "notimpl", else: "fail"), Base.encode64(String.slice(msg, 0, 500))]
              end
            _ -> nil
          end
        if out, do: IO.binwrite(:stdio, "@csb " <> Enum.join(out, " ") <> "\n")
        main()
    end
  end
end
"""


@register("elixir")
def gen_elixir(contract: Contract, opts: dict) -> Scaffold:
    mod = pascal(contract.module)
    stub = [f"defmodule {mod} do", '  @moduledoc """', *["  " + l for l in header_lines(contract)],
            "  Host services: Csb.Host.store_get/1, Csb.Host.store_put/2, ...", '  """', ""]
    for op in contract.ops:
        stub += [comment_block(op_doc(op), "  #"), f"  def {op.name}({', '.join('_' + n for n, _ in op.args)}) do",
                 '    raise "not implemented"', "  end", ""]
    stub.append("end")
    ex_sigs = "%{" + ", ".join(f'"{k}" => {{[{", ".join(json.dumps(t) for t in a)}], [{", ".join(json.dumps(t) for t in r)}]}}'
                               for k, (a, r) in sigs(contract).items()) + "}"
    deps = ", ".join(f'{{:{k}, "== {v}"}}' for k, v in (opts.get("deps") or {}).items())
    mix = (f'defmodule CsbSolution.MixProject do\n  use Mix.Project\n  def project, do: [app: :csb_solution, version: "1.0.0", '
           f'elixir: "~> 1.17", deps_path: System.get_env("CSB_DEPS_PATH", "deps"), deps: [{deps}]]\n  def application, do: [extra_applications: [:crypto, :public_key, :ssl]]\nend\n')
    files = {"lib/csb/host.ex": EX_HOST, "lib/csb/main.ex": EX_MAIN % {"sigs": ex_sigs, "module": mod},
             f"lib/{contract.module}.ex": "\n".join(stub) + "\n", "mix.exs": mix}
    return Scaffold(files=files, editable=[f"lib/{contract.module}.ex", "lib/**/*.ex"], protected=["lib/csb/host.ex", "lib/csb/main.ex"],
                    source_globs=["lib/**/*.ex"], build=[["sh", "-c", "[ -f mix.lock ] || cp /opt/csb/warm/mix.lock . 2>/dev/null; mix compile"]],
                    run=["mix", "run", "--no-compile", "--no-deps-check", "--no-start", "-e", "Csb.Main.main()"])
