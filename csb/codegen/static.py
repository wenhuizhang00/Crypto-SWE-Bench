"""Generators for statically typed languages: Go, Rust, C, C++, Java, Kotlin, Scala, C#, Swift, Dart."""
from __future__ import annotations

import json

from ..families.base import Contract, Op
from . import Scaffold, camel, pascal, register
from .common import comment_block, header_lines, op_doc


def _ops(contract: Contract) -> list[Op]:
    return list(contract.ops)


# ============================================================================ Go
GO_TYPES = {"bytes": "[]byte", "str": "string", "int": "int64", "bool": "bool", "list[str]": "[]string", "list[bytes]": "[][]byte"}
GO_DEC = {"bytes": "a.bytes()", "str": "a.str()", "int": "a.int64()", "bool": "a.boolean()", "list[str]": "a.listStr()",
          "list[bytes]": "a.listBytes()"}
GO_ENC = {"bytes": "out = append(out, csbE({v}))", "str": "out = append(out, csbE([]byte({v})))",
          "int": "out = append(out, strconv.FormatInt({v}, 10))", "bool": "out = append(out, csbBool({v}))",
          "list[str]": "for _, x := range {v} {{ out = append(out, csbE([]byte(x))) }}",
          "list[bytes]": "for _, x := range {v} {{ out = append(out, csbE(x)) }}"}

GO_MAIN = r"""// Protocol driver and host services (generated; do not edit: restored before grading).
package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

var errNotImplemented = errors.New("not implemented")
var csbIn = bufio.NewReaderSize(os.Stdin, 1<<20)
var csbOut = bufio.NewWriterSize(os.Stdout, 1<<20)

func csbE(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return base64.StdEncoding.EncodeToString(b)
}

func csbD(t string) ([]byte, error) {
	if t == "-" {
		return []byte{}, nil
	}
	return base64.StdEncoding.DecodeString(t)
}

func csbBool(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func csbReadLine() (string, error) {
	s, err := csbIn.ReadString('\n')
	if err != nil && s == "" {
		return "", err
	}
	return strings.TrimRight(s, "\r\n"), nil
}

func csbWrite(s string) {
	csbOut.WriteString(s + "\n")
	csbOut.Flush()
}

func csbHostCall(method string, toks ...string) ([]string, error) {
	line := "@csb host " + method
	if len(toks) > 0 {
		line += " " + strings.Join(toks, " ")
	}
	csbWrite(line)
	resp, err := csbReadLine()
	if err != nil {
		return nil, errors.New("host connection closed")
	}
	p := strings.Fields(resp)
	if len(p) < 2 || p[0] != "H" {
		return nil, errors.New("protocol error")
	}
	if p[1] == "ok" {
		return p[2:], nil
	}
	msg := ""
	if len(p) > 3 {
		b, _ := csbD(p[3])
		msg = string(b)
	}
	return nil, fmt.Errorf("host error %%s: %%s", p[2], msg)
}

// hostStoreGet returns (nil, nil) when the key does not exist.
func hostStoreGet(key string) ([]byte, error) {
	r, err := csbHostCall("store.get", csbE([]byte(key)))
	if err != nil {
		return nil, err
	}
	if r[0] == "~" {
		return nil, nil
	}
	return csbD(r[0])
}

func hostStorePut(key string, value []byte) error {
	_, err := csbHostCall("store.put", csbE([]byte(key)), csbE(value))
	return err
}

func hostStoreDelete(key string) error {
	_, err := csbHostCall("store.delete", csbE([]byte(key)))
	return err
}

func hostStoreKeys(prefix string) ([]string, error) {
	r, err := csbHostCall("store.keys", csbE([]byte(prefix)))
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(r))
	for _, t := range r {
		b, _ := csbD(t)
		out = append(out, string(b))
	}
	return out, nil
}

func hostKmsGenerateDataKey(keyID, context string) ([]byte, []byte, error) {
	r, err := csbHostCall("kms.generate_data_key", csbE([]byte(keyID)), csbE([]byte(context)))
	if err != nil {
		return nil, nil, err
	}
	pt, _ := csbD(r[0])
	wr, _ := csbD(r[1])
	return pt, wr, nil
}

func hostKmsEncrypt(keyID string, plaintext []byte, context string) ([]byte, error) {
	r, err := csbHostCall("kms.encrypt", csbE([]byte(keyID)), csbE(plaintext), csbE([]byte(context)))
	if err != nil {
		return nil, err
	}
	return csbD(r[0])
}

func hostKmsDecrypt(wrapped []byte, context string) ([]byte, error) {
	r, err := csbHostCall("kms.decrypt", csbE(wrapped), csbE([]byte(context)))
	if err != nil {
		return nil, err
	}
	return csbD(r[0])
}

func hostKeysActive() (string, error) {
	r, err := csbHostCall("keys.active")
	if err != nil {
		return "", err
	}
	b, err := csbD(r[0])
	return string(b), err
}

func hostKeysGet(version string) ([]byte, error) {
	r, err := csbHostCall("keys.get", csbE([]byte(version)))
	if err != nil {
		return nil, err
	}
	return csbD(r[0])
}

type csbArgs struct {
	toks []string
	i    int
	err  error
}

func (a *csbArgs) next() string {
	if a.i >= len(a.toks) {
		a.err = errors.New("missing argument")
		return "-"
	}
	t := a.toks[a.i]
	a.i++
	return t
}
func (a *csbArgs) bytes() []byte {
	b, err := csbD(a.next())
	if err != nil {
		a.err = err
	}
	return b
}
func (a *csbArgs) str() string { return string(a.bytes()) }
func (a *csbArgs) int64() int64 {
	v, err := strconv.ParseInt(a.next(), 10, 64)
	if err != nil {
		a.err = err
	}
	return v
}
func (a *csbArgs) boolean() bool { return a.next() == "1" }
func (a *csbArgs) listStr() []string {
	out := []string{}
	for a.i < len(a.toks) {
		out = append(out, a.str())
	}
	return out
}
func (a *csbArgs) listBytes() [][]byte {
	out := [][]byte{}
	for a.i < len(a.toks) {
		out = append(out, a.bytes())
	}
	return out
}

func csbDispatch(op string, toks []string) (out []string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %%v", r)
		}
	}()
	a := &csbArgs{toks: toks}
	_ = a
	switch op {
	case "__ping":
		return toks, nil
%(cases)s
	}
	return nil, errors.New("unknown op " + op)
}

func main() {
	for {
		line, err := csbReadLine()
		if err != nil {
			return
		}
		p := strings.Fields(line)
		if len(p) < 2 || p[0] != "R" {
			continue
		}
		out, err := csbDispatch(p[1], p[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			code := "fail"
			if errors.Is(err, errNotImplemented) {
				code = "notimpl"
			}
			msg := err.Error()
			if len(msg) > 500 {
				msg = msg[:500]
			}
			csbWrite("@csb err " + code + " " + csbE([]byte(msg)))
			continue
		}
		csbWrite("@csb ok " + strings.Join(out, " "))
	}
}
"""


def _go_case(op: Op) -> str:
    lines = [f'\tcase "{op.name}":']
    names = []
    for i, (n, t) in enumerate(op.args):
        lines.append(f"\t\tx{i} := {GO_DEC[t]}")
        names.append(f"x{i}")
    lines.append("\t\tif a.err != nil {\n\t\t\treturn nil, a.err\n\t\t}")
    rets = [f"r{i}" for i in range(len(op.returns))]
    lhs = ", ".join(rets + ["e"])
    lines.append(f"\t\t{lhs} := {camel(op.name)}({', '.join(names)})")
    lines.append("\t\tif e != nil {\n\t\t\treturn nil, e\n\t\t}")
    for i, (_, t) in enumerate(op.returns):
        lines.append("\t\t" + GO_ENC[t].format(v=f"r{i}"))
    lines.append("\t\treturn out, nil")
    return "\n".join(lines)


@register("go")
def gen_go(contract: Contract, opts: dict) -> Scaffold:
    stub = ["// " + l if l else "//" for l in header_lines(contract, "camel")]
    stub = ["package main", "", *stub,
            "// Host services: hostStoreGet, hostStorePut, hostStoreDelete, hostStoreKeys, hostKmsGenerateDataKey, hostKmsEncrypt,",
            "// hostKmsDecrypt, hostKeysActive, hostKeysGet (defined in main.go). Return errNotImplemented until implemented.", ""]
    for op in contract.ops:
        args = ", ".join(f"{camel(n)} {GO_TYPES[t]}" for n, t in op.args)
        rets = [GO_TYPES[t] for _, t in op.returns] + ["error"]
        zero = {"[]byte": "nil", "string": '""', "int64": "0", "bool": "false", "[]string": "nil", "[][]byte": "nil"}
        stub += [comment_block(op_doc(op), "//"), f"func {camel(op.name)}({args}) ({', '.join(rets)}) {{",
                 f"\treturn {', '.join([zero[t] for t in rets[:-1]] + ['errNotImplemented'])}", "}", ""]
    cases = "\n".join(_go_case(op) for op in contract.ops)
    gomod = "module csbsolution\n\ngo 1.23\n"
    deps = opts.get("deps") or {}
    if deps:
        gomod += "\nrequire (\n" + "".join(f"\t{k} {v}\n" for k, v in deps.items()) + ")\n"
    files = {"main.go": GO_MAIN % {"cases": cases}, "solution.go": "\n".join(stub) + "\n", "go.mod": gomod}
    return Scaffold(files=files, editable=["solution.go", "*.go"], protected=["main.go"], source_globs=["*.go"],
                    build=[["go", "build", "-o", "bin/solution", "."]], run=["bin/solution"])


# ============================================================================ Rust
RS_TYPES = {"bytes": "Vec<u8>", "str": "String", "int": "i64", "bool": "bool", "list[str]": "Vec<String>", "list[bytes]": "Vec<Vec<u8>>"}
RS_DEC = {"bytes": "a.bytes()?", "str": "a.string()?", "int": "a.int()?", "bool": "a.boolean()?", "list[str]": "a.list_str()?",
          "list[bytes]": "a.list_bytes()?"}
RS_ENC = {"bytes": "out.push(csb::enc(&{v}));", "str": "out.push(csb::enc({v}.as_bytes()));", "int": "out.push({v}.to_string());",
          "bool": "out.push(if {v} {{ \"1\".into() }} else {{ \"0\".into() }});",
          "list[str]": "for x in {v}.iter() {{ out.push(csb::enc(x.as_bytes())); }}",
          "list[bytes]": "for x in {v}.iter() {{ out.push(csb::enc(x)); }}"}

RS_CSB = r"""//! Protocol helpers (generated; do not edit).
const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn enc(data: &[u8]) -> String {
    if data.is_empty() {
        return "-".into();
    }
    let mut s = String::with_capacity((data.len() + 2) / 3 * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        s.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    s
}

pub fn dec(t: &str) -> Result<Vec<u8>, String> {
    if t == "-" {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(t.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0;
    for ch in t.bytes() {
        if ch == b'=' {
            break;
        }
        let v = T.iter().position(|&c| c == ch).ok_or_else(|| "bad base64".to_string())? as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

pub fn read_line() -> Option<String> {
    use std::io::BufRead;
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim_end_matches(['\r', '\n']).to_string()),
    }
}

pub fn write_line(s: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(s.as_bytes());
    let _ = out.write_all(b"\n");
    let _ = out.flush();
}
"""

RS_HOST = r"""//! Host services (generated; do not edit).
use crate::csb;

fn call(method: &str, toks: &[String]) -> Result<Vec<String>, String> {
    let mut line = format!("@csb host {}", method);
    for t in toks {
        line.push(' ');
        line.push_str(t);
    }
    csb::write_line(&line);
    let resp = csb::read_line().ok_or("host connection closed")?;
    let p: Vec<&str> = resp.split(' ').filter(|x| !x.is_empty()).collect();
    if p.len() < 2 || p[0] != "H" {
        return Err("protocol error".into());
    }
    if p[1] == "ok" {
        return Ok(p[2..].iter().map(|s| s.to_string()).collect());
    }
    let msg = p.get(3).map(|t| String::from_utf8_lossy(&csb::dec(t).unwrap_or_default()).to_string()).unwrap_or_default();
    Err(format!("host error {}: {}", p.get(2).unwrap_or(&""), msg))
}

fn s(x: &str) -> String { csb::enc(x.as_bytes()) }

/// Ok(None) when the key does not exist.
pub fn store_get(key: &str) -> Result<Option<Vec<u8>>, String> {
    let r = call("store.get", &[s(key)])?;
    if r[0] == "~" { Ok(None) } else { csb::dec(&r[0]).map(Some) }
}
pub fn store_put(key: &str, value: &[u8]) -> Result<(), String> { call("store.put", &[s(key), csb::enc(value)]).map(|_| ()) }
pub fn store_delete(key: &str) -> Result<(), String> { call("store.delete", &[s(key)]).map(|_| ()) }
pub fn store_keys(prefix: &str) -> Result<Vec<String>, String> {
    call("store.keys", &[s(prefix)])?.iter().map(|t| csb::dec(t).map(|b| String::from_utf8_lossy(&b).to_string())).collect()
}
pub fn kms_generate_data_key(key_id: &str, context: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let r = call("kms.generate_data_key", &[s(key_id), s(context)])?;
    Ok((csb::dec(&r[0])?, csb::dec(&r[1])?))
}
pub fn kms_encrypt(key_id: &str, plaintext: &[u8], context: &str) -> Result<Vec<u8>, String> {
    csb::dec(&call("kms.encrypt", &[s(key_id), csb::enc(plaintext), s(context)])?[0])
}
pub fn kms_decrypt(wrapped: &[u8], context: &str) -> Result<Vec<u8>, String> {
    csb::dec(&call("kms.decrypt", &[csb::enc(wrapped), s(context)])?[0])
}
pub fn keys_active() -> Result<String, String> {
    Ok(String::from_utf8_lossy(&csb::dec(&call("keys.active", &[])?[0])?).to_string())
}
pub fn keys_get(version: &str) -> Result<Vec<u8>, String> { csb::dec(&call("keys.get", &[s(version)])?[0]) }
"""

RS_MAIN = r"""//! Protocol driver (generated; do not edit: restored before grading).
#![allow(dead_code, unused_imports, clippy::all)]
mod csb;
pub mod host;
mod solution;

struct Args {
    toks: Vec<String>,
    i: usize,
}

impl Args {
    fn next(&mut self) -> Result<String, String> {
        let t = self.toks.get(self.i).cloned().ok_or("missing argument")?;
        self.i += 1;
        Ok(t)
    }
    fn bytes(&mut self) -> Result<Vec<u8>, String> { csb::dec(&self.next()?) }
    fn string(&mut self) -> Result<String, String> { String::from_utf8(self.bytes()?).map_err(|e| e.to_string()) }
    fn int(&mut self) -> Result<i64, String> { self.next()?.parse::<i64>().map_err(|e| e.to_string()) }
    fn boolean(&mut self) -> Result<bool, String> { Ok(self.next()? == "1") }
    fn list_str(&mut self) -> Result<Vec<String>, String> {
        let mut v = Vec::new();
        while self.i < self.toks.len() { v.push(self.string()?); }
        Ok(v)
    }
    fn list_bytes(&mut self) -> Result<Vec<Vec<u8>>, String> {
        let mut v = Vec::new();
        while self.i < self.toks.len() { v.push(self.bytes()?); }
        Ok(v)
    }
}

fn dispatch(op: &str, toks: Vec<String>) -> Result<Vec<String>, String> {
    let mut a = Args { toks, i: 0 };
    let mut out: Vec<String> = Vec::new();
    match op {
        "__ping" => return Ok(a.toks.clone()),
%(cases)s
        _ => return Err(format!("unknown op {}", op)),
    }
    Ok(out)
}

fn main() {
    while let Some(line) = csb::read_line() {
        let p: Vec<String> = line.split(' ').filter(|x| !x.is_empty()).map(String::from).collect();
        if p.len() < 2 || p[0] != "R" {
            continue;
        }
        let op = p[1].clone();
        let toks = p[2..].to_vec();
        let res = std::panic::catch_unwind(|| dispatch(&op, toks)).unwrap_or_else(|_| Err("panic".into()));
        match res {
            Ok(out) => csb::write_line(&format!("@csb ok {}", out.join(" "))),
            Err(e) => {
                eprintln!("{}", e);
                let code = if e.starts_with("not implemented") { "notimpl" } else { "fail" };
                let msg: String = e.chars().take(500).collect();
                csb::write_line(&format!("@csb err {} {}", code, csb::enc(msg.as_bytes())));
            }
        }
    }
}
"""


def _rs_case(op: Op) -> str:
    args = ", ".join(RS_DEC[t] for _, t in op.args)
    lines = [f'        "{op.name}" => {{']
    n = len(op.returns)
    if n == 0:
        lines.append(f"            solution::{op.name}({args})?;")
    elif n == 1:
        lines.append(f"            let r0 = solution::{op.name}({args})?;")
    else:
        lines.append(f"            let ({', '.join(f'r{i}' for i in range(n))}) = solution::{op.name}({args})?;")
    for i, (_, t) in enumerate(op.returns):
        lines.append("            " + RS_ENC[t].format(v=f"r{i}"))
    lines.append("        }")
    return "\n".join(lines)


@register("rust")
def gen_rust(contract: Contract, opts: dict) -> Scaffold:
    stub = ["//! " + l if l else "//!" for l in header_lines(contract)]
    stub += ["#![allow(unused_imports, unused_variables)]", "use crate::host;", ""]
    for op in contract.ops:
        args = ", ".join(f"{n}: {RS_TYPES[t]}" for n, t in op.args)
        if not op.returns:
            ret = "()"
        elif len(op.returns) == 1:
            ret = RS_TYPES[op.returns[0][1]]
        else:
            ret = "(" + ", ".join(RS_TYPES[t] for _, t in op.returns) + ")"
        stub += [comment_block(op_doc(op), "///"), f"pub fn {op.name}({args}) -> Result<{ret}, String> {{",
                 '    Err("not implemented".into())', "}", ""]
    deps = opts.get("deps") or {}
    cargo = ('[package]\nname = "csb-solution"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\n'
             + "".join(f'{k} = "={v}"\n' for k, v in deps.items()) + '\n[profile.release]\nopt-level = 2\n')
    files = {"Cargo.toml": cargo, "src/main.rs": RS_MAIN % {"cases": "\n".join(_rs_case(op) for op in contract.ops)},
             "src/csb.rs": RS_CSB, "src/host.rs": RS_HOST, "src/solution.rs": "\n".join(stub) + "\n"}
    return Scaffold(files=files, editable=["src/solution.rs", "src/**/*.rs"], protected=["src/main.rs", "src/csb.rs", "src/host.rs"],
                    source_globs=["src/**/*.rs"],
                    # the image's warm target dir holds the pinned crates compiled at the same absolute path
                    build=[["sh", "-c", "CARGO_TARGET_DIR=/opt/csb/warm/target cargo build --release --quiet --offline && "
                                        "mkdir -p target/release && cp --sparse=never /opt/csb/warm/target/release/csb-solution target/release/"]]
                    if deps else [["cargo", "build", "--release", "--quiet"]],
                    run=["target/release/csb-solution"])


# ============================================================================ C
def _native_tracer(opts: dict) -> list[list[str]]:
    """Docker builds also compile the LD_PRELOAD runtime tracer (mounted at /opt/csb-tracers) next to the binary; a
    tracer that fails to build only disables tracing."""
    if not opts.get("deps"):
        return []
    return [["sh", "-c", "[ ! -f /opt/csb-tracers/c/csbtrace.c ] || "
                         "cc -O2 -shared -fPIC -o bin/csbtrace.so /opt/csb-tracers/c/csbtrace.c -ldl 2>/dev/null || true"]]


C_TYPES_IN = {"bytes": "const csb_bytes *{n}", "str": "const char *{n}", "int": "int64_t {n}", "bool": "bool {n}",
              "list[str]": "const csb_strlist *{n}", "list[bytes]": "const csb_byteslist *{n}"}
C_TYPES_OUT = {"bytes": "csb_bytes *out_{n}", "str": "char **out_{n}", "int": "int64_t *out_{n}", "bool": "bool *out_{n}",
               "list[str]": "csb_strlist *out_{n}", "list[bytes]": "csb_byteslist *out_{n}"}

C_HEADER = r"""/* Crypto-SWE-Bench C runtime (generated; do not edit: restored before grading). */
#ifndef CSB_H
#define CSB_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { uint8_t *data; size_t len; } csb_bytes;
typedef struct { char **items; size_t len; } csb_strlist;
typedef struct { csb_bytes *items; size_t len; } csb_byteslist;

#define CSB_OK 0
#define CSB_ERR 1
#define CSB_NOT_IMPLEMENTED 2

/* Record an error message, then return CSB_ERR from the solution function. */
void csb_fail(const char *fmt, ...);
/* Output helpers: outputs are heap-allocated by the solution and freed by the runtime. */
csb_bytes csb_bytes_alloc(size_t len);
csb_bytes csb_bytes_copy(const void *data, size_t len);
char *csb_strdup(const char *s);

/* Host services: return CSB_OK or CSB_ERR (message via csb_fail). */
int csb_store_get(const char *key, csb_bytes *out, bool *found);
int csb_store_put(const char *key, const csb_bytes *value);
int csb_store_delete(const char *key);
int csb_store_keys(const char *prefix, csb_strlist *out);
int csb_kms_generate_data_key(const char *key_id, const char *context, csb_bytes *plaintext, csb_bytes *wrapped);
int csb_kms_encrypt(const char *key_id, const csb_bytes *plaintext, const char *context, csb_bytes *wrapped);
int csb_kms_decrypt(const csb_bytes *wrapped, const char *context, csb_bytes *plaintext);
int csb_keys_active(char **version);
int csb_keys_get(const char *version, csb_bytes *key);

/* Solution functions (implement in solution.c). Return CSB_OK, CSB_ERR or CSB_NOT_IMPLEMENTED. */
%(protos)s
#endif
"""

C_RUNTIME = r"""/* Protocol driver and host services (generated; do not edit: restored before grading). */
#define _GNU_SOURCE
#include "csb.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char csb_errbuf[1024];
void csb_fail(const char *fmt, ...) { va_list ap; va_start(ap, fmt); vsnprintf(csb_errbuf, sizeof csb_errbuf, fmt, ap); va_end(ap); }
csb_bytes csb_bytes_alloc(size_t len) { csb_bytes b = { malloc(len ? len : 1), len }; return b; }
csb_bytes csb_bytes_copy(const void *data, size_t len) { csb_bytes b = csb_bytes_alloc(len); if (len) memcpy(b.data, data, len); return b; }
char *csb_strdup(const char *s) { size_t n = strlen(s); char *r = malloc(n + 1); memcpy(r, s, n + 1); return r; }

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static char *b64e(const uint8_t *d, size_t n) {
    if (n == 0) return csb_strdup("-");
    char *o = malloc((n + 2) / 3 * 4 + 1), *p = o;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)d[i] << 16 | (i + 1 < n ? (uint32_t)d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
        *p++ = B64[v >> 18 & 63]; *p++ = B64[v >> 12 & 63];
        *p++ = i + 1 < n ? B64[v >> 6 & 63] : '='; *p++ = i + 2 < n ? B64[v & 63] : '=';
    }
    *p = 0;
    return o;
}
static int b64v(char c) { const char *p = c ? strchr(B64, c) : NULL; return p ? (int)(p - B64) : -1; }
static int b64d(const char *t, csb_bytes *out) {
    out->len = 0; out->data = malloc(strlen(t) * 3 / 4 + 3);
    if (strcmp(t, "-") == 0) return 0;
    uint32_t buf = 0; int bits = 0;
    for (const char *p = t; *p && *p != '='; p++) {
        int v = b64v(*p); if (v < 0) return -1;
        buf = buf << 6 | (uint32_t)v; bits += 6;
        if (bits >= 8) { bits -= 8; out->data[out->len++] = (uint8_t)(buf >> bits); buf &= (1u << bits) - 1; }
    }
    return 0;
}
static char *b64s(const char *s) { return b64e((const uint8_t *)s, strlen(s)); }
static char *dec_str(const char *t) { csb_bytes b; b64d(t, &b); char *s = malloc(b.len + 1); memcpy(s, b.data, b.len); s[b.len] = 0; free(b.data); return s; }

static char *line_buf = NULL; static size_t line_cap = 0;
static char *read_line(void) {
    ssize_t n = getline(&line_buf, &line_cap, stdin);
    if (n < 0) return NULL;
    while (n > 0 && (line_buf[n - 1] == '\n' || line_buf[n - 1] == '\r')) line_buf[--n] = 0;
    return line_buf;
}
static size_t split(char *s, char ***out) {
    size_t cap = 16, n = 0; char **v = malloc(cap * sizeof *v);
    for (char *tok = strtok(s, " "); tok; tok = strtok(NULL, " ")) { if (n == cap) v = realloc(v, (cap *= 2) * sizeof *v); v[n++] = strdup(tok); }
    *out = v; return n;
}
static void free_toks(char **t, size_t n) { for (size_t i = 0; i < n; i++) free(t[i]); free(t); }

static int host_call(const char *method, char **toks, size_t ntoks, char ***resp, size_t *nresp) {
    printf("@csb host %%s", method);
    for (size_t i = 0; i < ntoks; i++) printf(" %%s", toks[i]);
    printf("\n"); fflush(stdout);
    char *line = read_line();
    if (!line) { csb_fail("host connection closed"); return CSB_ERR; }
    char **p; size_t n = split(line, &p);
    if (n < 2 || strcmp(p[0], "H") != 0) { free_toks(p, n); csb_fail("protocol error"); return CSB_ERR; }
    if (strcmp(p[1], "ok") != 0) { char *m = n > 3 ? dec_str(p[3]) : csb_strdup(""); csb_fail("host error %%s: %%s", n > 2 ? p[2] : "", m); free(m); free_toks(p, n); return CSB_ERR; }
    *nresp = n - 2; *resp = malloc((n ? n : 1) * sizeof(char *));
    for (size_t i = 2; i < n; i++) (*resp)[i - 2] = strdup(p[i]);
    free_toks(p, n);
    return CSB_OK;
}
#define HOST(method, ...) char *targs[] = { __VA_ARGS__ }; char **r; size_t nr; \
    int rc = host_call(method, targs, sizeof targs / sizeof *targs, &r, &nr); \
    for (size_t i = 0; i < sizeof targs / sizeof *targs; i++) free(targs[i]); if (rc) return rc;

int csb_store_get(const char *key, csb_bytes *out, bool *found) {
    HOST("store.get", b64s(key));
    *found = strcmp(r[0], "~") != 0; if (*found) b64d(r[0], out); else { out->data = NULL; out->len = 0; }
    free_toks(r, nr); return CSB_OK;
}
int csb_store_put(const char *key, const csb_bytes *value) { HOST("store.put", b64s(key), b64e(value->data, value->len)); free_toks(r, nr); return CSB_OK; }
int csb_store_delete(const char *key) { HOST("store.delete", b64s(key)); free_toks(r, nr); return CSB_OK; }
int csb_store_keys(const char *prefix, csb_strlist *out) {
    HOST("store.keys", b64s(prefix));
    out->len = nr; out->items = malloc((nr ? nr : 1) * sizeof(char *));
    for (size_t i = 0; i < nr; i++) out->items[i] = dec_str(r[i]);
    free_toks(r, nr); return CSB_OK;
}
int csb_kms_generate_data_key(const char *key_id, const char *context, csb_bytes *pt, csb_bytes *wr) {
    HOST("kms.generate_data_key", b64s(key_id), b64s(context)); b64d(r[0], pt); b64d(r[1], wr); free_toks(r, nr); return CSB_OK;
}
int csb_kms_encrypt(const char *key_id, const csb_bytes *pt, const char *context, csb_bytes *wr) {
    HOST("kms.encrypt", b64s(key_id), b64e(pt->data, pt->len), b64s(context)); b64d(r[0], wr); free_toks(r, nr); return CSB_OK;
}
int csb_kms_decrypt(const csb_bytes *wr, const char *context, csb_bytes *pt) {
    HOST("kms.decrypt", b64e(wr->data, wr->len), b64s(context)); b64d(r[0], pt); free_toks(r, nr); return CSB_OK;
}
int csb_keys_active(char **version) { char **r; size_t nr; int rc = host_call("keys.active", NULL, 0, &r, &nr); if (rc) return rc; *version = dec_str(r[0]); free_toks(r, nr); return CSB_OK; }
int csb_keys_get(const char *version, csb_bytes *key) { HOST("keys.get", b64s(version)); b64d(r[0], key); free_toks(r, nr); return CSB_OK; }

typedef struct { char **items; size_t len, cap; } outv;
static void push(outv *o, char *s) { if (o->len == o->cap) o->items = realloc(o->items, (o->cap = o->cap ? o->cap * 2 : 8) * sizeof(char *)); o->items[o->len++] = s; }
static char *itoa64(int64_t v) { char *s = malloc(24); snprintf(s, 24, "%%lld", (long long)v); return s; }

static int dispatch(const char *op, char **toks, size_t n, outv *out) {
    size_t i = 0; (void)i;
%(cases)s
    csb_fail("unknown op %%s", op);
    return CSB_ERR;
}

int main(void) {
    char *line;
    while ((line = read_line()) != NULL) {
        char **p; size_t n = split(line, &p);
        if (n < 2 || strcmp(p[0], "R") != 0) { free_toks(p, n); continue; }
        outv out = {0};
        csb_errbuf[0] = 0;
        int rc;
        setenv("CSB_OP", p[1], 1);  /* read by the runtime tracer */
        if (strcmp(p[1], "__ping") == 0) { for (size_t k = 2; k < n; k++) push(&out, strdup(p[k])); rc = CSB_OK; }
        else rc = dispatch(p[1], p + 2, n - 2, &out);
        unsetenv("CSB_OP");
        if (rc == CSB_OK) {
            printf("@csb ok");
            for (size_t k = 0; k < out.len; k++) printf(" %%s", out.items[k]);
            printf("\n");
        } else {
            const char *msg = csb_errbuf[0] ? csb_errbuf : (rc == CSB_NOT_IMPLEMENTED ? "not implemented" : "error");
            fprintf(stderr, "%%s\n", msg);
            char *m = b64s(msg);
            printf("@csb err %%s %%s\n", rc == CSB_NOT_IMPLEMENTED ? "notimpl" : "fail", m);
            free(m);
        }
        fflush(stdout);
        for (size_t k = 0; k < out.len; k++) free(out.items[k]);
        free(out.items);
        free_toks(p, n);
    }
    return 0;
}
"""

C_DECL = {"bytes": "csb_bytes {v} = {{0}}; if (i >= n || b64d(toks[i++], &{v})) {{ csb_fail(\"bad argument\"); return CSB_ERR; }}",
          "str": "if (i >= n) {{ csb_fail(\"missing argument\"); return CSB_ERR; }} char *{v} = dec_str(toks[i++]);",
          "int": "if (i >= n) {{ csb_fail(\"missing argument\"); return CSB_ERR; }} int64_t {v} = strtoll(toks[i++], NULL, 10);",
          "bool": "if (i >= n) {{ csb_fail(\"missing argument\"); return CSB_ERR; }} bool {v} = strcmp(toks[i++], \"1\") == 0;",
          "list[str]": "csb_strlist {v} = {{ malloc((n + 1) * sizeof(char *)), 0 }}; while (i < n) {v}.items[{v}.len++] = dec_str(toks[i++]);",
          "list[bytes]": "csb_byteslist {v} = {{ malloc((n + 1) * sizeof(csb_bytes)), 0 }}; while (i < n) b64d(toks[i++], &{v}.items[{v}.len++]);"}
C_ARGREF = {"bytes": "&{v}", "str": "{v}", "int": "{v}", "bool": "{v}", "list[str]": "&{v}", "list[bytes]": "&{v}"}
C_OUTDECL = {"bytes": "csb_bytes {v} = {{0}};", "str": "char *{v} = NULL;", "int": "int64_t {v} = 0;", "bool": "bool {v} = false;",
             "list[str]": "csb_strlist {v} = {{0}};", "list[bytes]": "csb_byteslist {v} = {{0}};"}
C_ENC = {"bytes": "push(out, b64e({v}.data, {v}.len)); free({v}.data);", "str": "push(out, b64s({v} ? {v} : \"\")); free({v});",
         "int": "push(out, itoa64({v}));", "bool": "push(out, strdup({v} ? \"1\" : \"0\"));",
         "list[str]": "for (size_t k = 0; k < {v}.len; k++) {{ push(out, b64s({v}.items[k])); free({v}.items[k]); }} free({v}.items);",
         "list[bytes]": "for (size_t k = 0; k < {v}.len; k++) {{ push(out, b64e({v}.items[k].data, {v}.items[k].len)); free({v}.items[k].data); }} free({v}.items);"}
C_FREE_IN = {"bytes": "free({v}.data);", "str": "free({v});", "int": "", "bool": "",
             "list[str]": "for (size_t k = 0; k < {v}.len; k++) free({v}.items[k]); free({v}.items);",
             "list[bytes]": "for (size_t k = 0; k < {v}.len; k++) free({v}.items[k].data); free({v}.items);"}


def _c_name(contract: Contract, op: Op) -> str:
    return f"{contract.module}_{op.name}"


def _c_proto(contract: Contract, op: Op) -> str:
    params = [C_TYPES_IN[t].format(n=n) for n, t in op.args] + [C_TYPES_OUT[t].format(n=n) for n, t in op.returns]
    return f"int {_c_name(contract, op)}({', '.join(params) or 'void'})"


def _c_case(contract: Contract, op: Op) -> str:
    lines = [f'    if (strcmp(op, "{op.name}") == 0) {{']
    for k, (n, t) in enumerate(op.args):
        lines.append("        " + C_DECL[t].format(v=f"a{k}"))
    for k, (n, t) in enumerate(op.returns):
        lines.append("        " + C_OUTDECL[t].format(v=f"r{k}"))
    call_args = [C_ARGREF[t].format(v=f"a{k}") for k, (n, t) in enumerate(op.args)] + [f"&r{k}" for k in range(len(op.returns))]
    lines.append(f"        int rc = {_c_name(contract, op)}({', '.join(call_args)});")
    for k, (n, t) in enumerate(op.args):
        if C_FREE_IN[t]:
            lines.append("        " + C_FREE_IN[t].format(v=f"a{k}"))
    lines.append("        if (rc != CSB_OK) return rc;")
    for k, (n, t) in enumerate(op.returns):
        lines.append("        " + C_ENC[t].format(v=f"r{k}"))
    lines.append("        return CSB_OK;")
    lines.append("    }")
    return "\n".join(lines)


@register("c")
def gen_c(contract: Contract, opts: dict) -> Scaffold:
    protos = "\n".join(_c_proto(contract, op) + ";" for op in contract.ops)
    stub = ["/*", *[" * " + l for l in header_lines(contract)], " * Host services: csb_store_get(), csb_store_put(), ... declared in csb.h.",
            " * Report errors with csb_fail(\"...\") and return CSB_ERR.", " */", '#include "csb.h"', "#include <stdlib.h>",
            "#include <string.h>", ""]
    for op in contract.ops:
        stub += ["/*", *[" * " + l for l in op_doc(op)], " */", _c_proto(contract, op), "{",
                 *[f"    (void){n};" for n, _ in op.args], *[f"    (void)out_{n};" for n, _ in op.returns],
                 "    return CSB_NOT_IMPLEMENTED;", "}", ""]
    libs = opts.get("ldlibs", "-lssl -lcrypto -lsodium -largon2 -lcurl")
    files = {"src/csb.h": C_HEADER % {"protos": protos},
             "src/csb_runtime.c": C_RUNTIME % {"cases": "\n".join(_c_case(contract, op) for op in contract.ops)},
             "src/solution.c": "\n".join(stub) + "\n",
             "Makefile": f"CC ?= cc\nCFLAGS ?= -O2 -std=c17 -Wall\nLDLIBS ?= {libs}\n\nbin/solution: src/*.c src/*.h\n\tmkdir -p bin\n"
                         "\t$(CC) $(CFLAGS) -o bin/solution src/*.c $(LDFLAGS) $(LDLIBS)\n"}
    return Scaffold(files=files, editable=["src/solution.c", "src/**/*.c", "src/**/*.h"], protected=["src/csb.h", "src/csb_runtime.c", "Makefile"],
                    source_globs=["src/**/*.c", "src/**/*.h"], build=[["make", "-s", "bin/solution"]] + _native_tracer(opts),
                    run=["bin/solution"])


# ============================================================================ C++
CPP_TYPES = {"bytes": "csb::Bytes", "str": "std::string", "int": "int64_t", "bool": "bool", "list[str]": "std::vector<std::string>",
             "list[bytes]": "std::vector<csb::Bytes>"}

CPP_HEADER = r"""// Crypto-SWE-Bench C++ runtime (generated; do not edit: restored before grading).
#pragma once
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace csb {
using Bytes = std::vector<uint8_t>;
struct NotImplemented : std::runtime_error { NotImplemented() : std::runtime_error("not implemented") {} };
struct HostError : std::runtime_error { using std::runtime_error::runtime_error; };
// Host services (throw HostError on failure)
std::optional<Bytes> store_get(const std::string& key);
void store_put(const std::string& key, const Bytes& value);
void store_delete(const std::string& key);
std::vector<std::string> store_keys(const std::string& prefix = "");
std::pair<Bytes, Bytes> kms_generate_data_key(const std::string& key_id, const std::string& context = "");
Bytes kms_encrypt(const std::string& key_id, const Bytes& plaintext, const std::string& context = "");
Bytes kms_decrypt(const Bytes& wrapped, const std::string& context = "");
std::string keys_active();
Bytes keys_get(const std::string& version);
}  // namespace csb

// Solution functions (implement in solution.cpp); throw on invalid input.
namespace solution {
%(protos)s
}  // namespace solution
"""

CPP_RUNTIME = r"""// Protocol driver and host services (generated; do not edit: restored before grading).
#include "csb.hpp"
#include <cstdlib>
#include <iostream>
#include <sstream>

namespace {
const char* B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
std::string enc(const csb::Bytes& d) {
    if (d.empty()) return "-";
    std::string o;
    for (size_t i = 0; i < d.size(); i += 3) {
        uint32_t v = uint32_t(d[i]) << 16 | (i + 1 < d.size() ? uint32_t(d[i + 1]) << 8 : 0) | (i + 2 < d.size() ? d[i + 2] : 0);
        o += B64[v >> 18 & 63]; o += B64[v >> 12 & 63];
        o += i + 1 < d.size() ? B64[v >> 6 & 63] : '='; o += i + 2 < d.size() ? B64[v & 63] : '=';
    }
    return o;
}
std::string encs(const std::string& s) { return enc(csb::Bytes(s.begin(), s.end())); }
csb::Bytes dec(const std::string& t) {
    csb::Bytes o;
    if (t == "-") return o;
    uint32_t buf = 0; int bits = 0;
    for (char c : t) {
        if (c == '=') break;
        const char* p = std::strchr(B64, c);
        if (!p || !c) throw std::runtime_error("bad base64");
        buf = buf << 6 | uint32_t(p - B64); bits += 6;
        if (bits >= 8) { bits -= 8; o.push_back(uint8_t(buf >> bits)); buf &= (1u << bits) - 1; }
    }
    return o;
}
std::string decs(const std::string& t) { auto b = dec(t); return std::string(b.begin(), b.end()); }
std::vector<std::string> split(const std::string& s) {
    std::vector<std::string> v; std::istringstream in(s); std::string t;
    while (in >> t) v.push_back(t);
    return v;
}
std::vector<std::string> call(const std::string& method, const std::vector<std::string>& toks) {
    std::string line = "@csb host " + method;
    for (auto& t : toks) line += " " + t;
    std::cout << line << "\n" << std::flush;
    std::string resp;
    if (!std::getline(std::cin, resp)) throw csb::HostError("host connection closed");
    auto p = split(resp);
    if (p.size() < 2 || p[0] != "H") throw csb::HostError("protocol error");
    if (p[1] == "ok") return std::vector<std::string>(p.begin() + 2, p.end());
    throw csb::HostError("host error " + (p.size() > 2 ? p[2] : "") + ": " + (p.size() > 3 ? decs(p[3]) : ""));
}
struct Args {
    std::vector<std::string> toks; size_t i = 0;
    std::string next() { if (i >= toks.size()) throw std::runtime_error("missing argument"); return toks[i++]; }
    csb::Bytes bytes() { return dec(next()); }
    std::string str() { return decs(next()); }
    int64_t integer() { return std::stoll(next()); }
    bool boolean() { return next() == "1"; }
    std::vector<std::string> list_str() { std::vector<std::string> v; while (i < toks.size()) v.push_back(str()); return v; }
    std::vector<csb::Bytes> list_bytes() { std::vector<csb::Bytes> v; while (i < toks.size()) v.push_back(bytes()); return v; }
};
void put(std::vector<std::string>& o, const csb::Bytes& v) { o.push_back(enc(v)); }
void put(std::vector<std::string>& o, const std::string& v) { o.push_back(encs(v)); }
void put(std::vector<std::string>& o, int64_t v) { o.push_back(std::to_string(v)); }
void put(std::vector<std::string>& o, bool v) { o.push_back(v ? "1" : "0"); }
void put(std::vector<std::string>& o, const std::vector<std::string>& v) { for (auto& x : v) o.push_back(encs(x)); }
void put(std::vector<std::string>& o, const std::vector<csb::Bytes>& v) { for (auto& x : v) o.push_back(enc(x)); }
}  // namespace

namespace csb {
std::optional<Bytes> store_get(const std::string& key) { auto r = call("store.get", {encs(key)}); if (r.at(0) == "~") return std::nullopt; return dec(r[0]); }
void store_put(const std::string& key, const Bytes& value) { call("store.put", {encs(key), enc(value)}); }
void store_delete(const std::string& key) { call("store.delete", {encs(key)}); }
std::vector<std::string> store_keys(const std::string& prefix) { std::vector<std::string> o; for (auto& t : call("store.keys", {encs(prefix)})) o.push_back(decs(t)); return o; }
std::pair<Bytes, Bytes> kms_generate_data_key(const std::string& key_id, const std::string& context) { auto r = call("kms.generate_data_key", {encs(key_id), encs(context)}); return {dec(r.at(0)), dec(r.at(1))}; }
Bytes kms_encrypt(const std::string& key_id, const Bytes& plaintext, const std::string& context) { return dec(call("kms.encrypt", {encs(key_id), enc(plaintext), encs(context)}).at(0)); }
Bytes kms_decrypt(const Bytes& wrapped, const std::string& context) { return dec(call("kms.decrypt", {enc(wrapped), encs(context)}).at(0)); }
std::string keys_active() { return decs(call("keys.active", {}).at(0)); }
Bytes keys_get(const std::string& version) { return dec(call("keys.get", {encs(version)}).at(0)); }
}  // namespace csb

static std::vector<std::string> dispatch(const std::string& op, Args& a) {
    std::vector<std::string> out;
    if (op == "__ping") return a.toks;
%(cases)s
    throw std::runtime_error("unknown op " + op);
}

int main() {
    std::ios::sync_with_stdio(false);
    std::string line;
    while (std::getline(std::cin, line)) {
        auto p = split(line);
        if (p.size() < 2 || p[0] != "R") continue;
        Args a{std::vector<std::string>(p.begin() + 2, p.end())};
        setenv("CSB_OP", p[1].c_str(), 1);  // read by the runtime tracer
        try {
            auto out = dispatch(p[1], a);
            unsetenv("CSB_OP");
            std::string s = "@csb ok";
            for (auto& t : out) s += " " + t;
            std::cout << s << "\n" << std::flush;
        } catch (const csb::NotImplemented& e) {
            std::cout << "@csb err notimpl " << encs(e.what()) << "\n" << std::flush;
        } catch (const std::exception& e) {
            std::cerr << e.what() << "\n";
            std::cout << "@csb err fail " << encs(std::string(e.what()).substr(0, 500)) << "\n" << std::flush;
        }
    }
    return 0;
}
"""

CPP_DEC = {"bytes": "a.bytes()", "str": "a.str()", "int": "a.integer()", "bool": "a.boolean()", "list[str]": "a.list_str()",
           "list[bytes]": "a.list_bytes()"}


def _cpp_ret(op: Op) -> str:
    if not op.returns:
        return "void"
    if len(op.returns) == 1:
        return CPP_TYPES[op.returns[0][1]]
    return "std::pair<" + ", ".join(CPP_TYPES[t] for _, t in op.returns) + ">"


def _cpp_proto(op: Op) -> str:
    def p(n, t):
        ty = CPP_TYPES[t]
        return f"{ty} {n}" if t in ("int", "bool") else f"const {ty}& {n}"
    return f"{_cpp_ret(op)} {op.name}({', '.join(p(n, t) for n, t in op.args)})"


def _cpp_case(op: Op) -> str:
    lines = [f'    if (op == "{op.name}") {{']
    for k, (n, t) in enumerate(op.args):
        lines.append(f"        auto a{k} = {CPP_DEC[t]};")
    call = f"solution::{op.name}({', '.join(f'a{k}' for k in range(len(op.args)))})"
    if not op.returns:
        lines.append(f"        {call};")
    elif len(op.returns) == 1:
        lines.append(f"        put(out, {call});")
    else:
        lines.append(f"        auto r = {call};")
        lines.append("        put(out, r.first); put(out, r.second);")
    lines.append("        return out;")
    lines.append("    }")
    return "\n".join(lines)


@register("cpp")
def gen_cpp(contract: Contract, opts: dict) -> Scaffold:
    protos = "\n".join(_cpp_proto(op) + ";" for op in contract.ops)
    stub = ["/*", *[" * " + l for l in header_lines(contract)], " * Host services: csb::store_get(), csb::store_put(), ... (csb.hpp).",
            " */", '#include "csb.hpp"', "", "namespace solution {", ""]
    for op in contract.ops:
        stub += [comment_block(op_doc(op), "//"), _cpp_proto(op) + " {", "    throw csb::NotImplemented();", "}", ""]
    stub.append("}  // namespace solution")
    libs = opts.get("ldlibs", "-lssl -lcrypto -lsodium -largon2 -lcurl")
    files = {"src/csb.hpp": CPP_HEADER % {"protos": protos},
             "src/csb_runtime.cpp": (CPP_RUNTIME % {"cases": "\n".join(_cpp_case(op) for op in contract.ops)}).replace(
                 "#include <sstream>", "#include <sstream>\n#include <cstring>"),
             "src/solution.cpp": "\n".join(stub) + "\n",
             "Makefile": f"CXX ?= c++\nCXXFLAGS ?= -O2 -std=c++20 -Wall\nLDLIBS ?= {libs}\n\nbin/solution: src/*.cpp src/*.hpp\n\tmkdir -p bin\n"
                         "\t$(CXX) $(CXXFLAGS) -o bin/solution src/*.cpp $(LDFLAGS) $(LDLIBS)\n"}
    return Scaffold(files=files, editable=["src/solution.cpp", "src/**/*.cpp", "src/**/*.hpp"],
                    protected=["src/csb.hpp", "src/csb_runtime.cpp", "Makefile"], source_globs=["src/**/*.cpp", "src/**/*.hpp"],
                    build=[["make", "-s", "bin/solution"]] + _native_tracer(opts), run=["bin/solution"])


# ============================================================================ JVM family (Java / Kotlin / Scala)
JAVA_TYPES = {"bytes": "byte[]", "str": "String", "int": "long", "bool": "boolean", "list[str]": "java.util.List<String>",
              "list[bytes]": "java.util.List<byte[]>"}

JAVA_HOST = r"""// Host services (generated; do not edit).
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public final class CsbHost {
    static final BufferedReader IN = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8), 1 << 20);
    static final PrintStream OUT = new PrintStream(new FileOutputStream(FileDescriptor.out), false, StandardCharsets.UTF_8);
    public static final class HostException extends RuntimeException { HostException(String m) { super(m); } }
    static String e(byte[] b) { return b == null || b.length == 0 ? "-" : Base64.getEncoder().encodeToString(b); }
    static String es(String s) { return e(s.getBytes(StandardCharsets.UTF_8)); }
    static byte[] d(String t) { return t.equals("-") ? new byte[0] : Base64.getDecoder().decode(t); }
    static String ds(String t) { return new String(d(t), StandardCharsets.UTF_8); }
    static List<String> split(String s) { List<String> o = new ArrayList<>(); for (String x : s.split(" ")) if (!x.isEmpty()) o.add(x); return o; }
    static List<String> call(String method, String... toks) {
        OUT.print("@csb host " + method + (toks.length > 0 ? " " + String.join(" ", toks) : "") + "\n"); OUT.flush();
        String line;
        try { line = IN.readLine(); } catch (IOException ex) { throw new HostException(ex.toString()); }
        if (line == null) throw new HostException("host connection closed");
        List<String> p = split(line);
        if (p.size() < 2 || !p.get(0).equals("H")) throw new HostException("protocol error");
        if (p.get(1).equals("ok")) return p.subList(2, p.size());
        throw new HostException("host error " + p.get(2) + ": " + (p.size() > 3 ? ds(p.get(3)) : ""));
    }
    /** Returns null when the key does not exist. */
    public static byte[] storeGet(String key) { String t = call("store.get", es(key)).get(0); return t.equals("~") ? null : d(t); }
    public static void storePut(String key, byte[] value) { call("store.put", es(key), e(value)); }
    public static void storeDelete(String key) { call("store.delete", es(key)); }
    public static List<String> storeKeys(String prefix) { List<String> o = new ArrayList<>(); for (String t : call("store.keys", es(prefix))) o.add(ds(t)); return o; }
    /** Returns {plaintext, wrapped}. */
    public static byte[][] kmsGenerateDataKey(String keyId, String context) { List<String> r = call("kms.generate_data_key", es(keyId), es(context)); return new byte[][]{d(r.get(0)), d(r.get(1))}; }
    public static byte[] kmsEncrypt(String keyId, byte[] plaintext, String context) { return d(call("kms.encrypt", es(keyId), e(plaintext), es(context)).get(0)); }
    public static byte[] kmsDecrypt(byte[] wrapped, String context) { return d(call("kms.decrypt", e(wrapped), es(context)).get(0)); }
    public static String keysActive() { return ds(call("keys.active").get(0)); }
    public static byte[] keysGet(String version) { return d(call("keys.get", es(version)).get(0)); }
}
"""

JAVA_MAIN = r"""// Protocol driver (generated; do not edit: restored before grading).
import java.util.*;

public final class CsbMain {
    static int i;
    static List<String> toks;
    static String next() { if (i >= toks.size()) throw new IllegalArgumentException("missing argument"); return toks.get(i++); }
    static byte[] bytes() { return CsbHost.d(next()); }
    static String str() { return CsbHost.ds(next()); }
    static long integer() { return Long.parseLong(next()); }
    static boolean bool() { return next().equals("1"); }
    static List<String> listStr() { List<String> o = new ArrayList<>(); while (i < toks.size()) o.add(str()); return o; }
    static List<byte[]> listBytes() { List<byte[]> o = new ArrayList<>(); while (i < toks.size()) o.add(bytes()); return o; }
    static void put(List<String> o, byte[] v) { o.add(CsbHost.e(v)); }
    static void put(List<String> o, String v) { o.add(CsbHost.es(v)); }
    static void put(List<String> o, long v) { o.add(Long.toString(v)); }
    static void put(List<String> o, boolean v) { o.add(v ? "1" : "0"); }
    static void putListStr(List<String> o, List<String> v) { for (String x : v) o.add(CsbHost.es(x)); }
    static void putListBytes(List<String> o, List<byte[]> v) { for (byte[] x : v) o.add(CsbHost.e(x)); }

    static List<String> dispatch(String op) throws Exception {
        List<String> out = new ArrayList<>();
        switch (op) {
            case "__ping": return new ArrayList<>(toks);
%(cases)s
            default: throw new IllegalArgumentException("unknown op " + op);
        }
        return out;
    }

    public static void main(String[] args) throws Exception {
        String line;
        while ((line = CsbHost.IN.readLine()) != null) {
            List<String> p = CsbHost.split(line);
            if (p.size() < 2 || !p.get(0).equals("R")) continue;
            toks = p.subList(2, p.size()); i = 0;
            System.setProperty("csb.op", p.get(1));  // read by the runtime tracer
            try {
                List<String> out = dispatch(p.get(1));
                CsbHost.OUT.print("@csb ok " + String.join(" ", out) + "\n");
            } catch (Throwable ex) {
                Throwable root = ex;
                ex.printStackTrace(System.err);
                String code = (root instanceof UnsupportedOperationException || root.getClass().getSimpleName().equals("NotImplementedError")) ? "notimpl" : "fail";
                String msg = root.getClass().getSimpleName() + ": " + root.getMessage();
                CsbHost.OUT.print("@csb err " + code + " " + CsbHost.es(msg.length() > 500 ? msg.substring(0, 500) : msg) + "\n");
            }
            CsbHost.OUT.flush();
        }
    }
}
"""

JAVA_DEC = {"bytes": "bytes()", "str": "str()", "int": "integer()", "bool": "bool()", "list[str]": "listStr()", "list[bytes]": "listBytes()"}
JAVA_PUT = {"bytes": "put(out, {v});", "str": "put(out, {v});", "int": "put(out, {v});", "bool": "put(out, {v});",
            "list[str]": "putListStr(out, {v});", "list[bytes]": "putListBytes(out, {v});"}


def _record_name(op: Op) -> str:
    return pascal(op.name) + "Result"


def _java_case(op: Op, cls: str, lang: str) -> str:
    args = ", ".join(JAVA_DEC[t] for _, t in op.args)
    lines = [f'            case "{op.name}": {{']
    call = f"{cls}.{camel(op.name)}({args})"
    if not op.returns:
        lines.append(f"                {call};")
    elif len(op.returns) == 1:
        lines.append("                " + JAVA_PUT[op.returns[0][1]].format(v=call))
    else:
        lines.append(f"                var r = {call};")
        for k, (n, t) in enumerate(op.returns):
            acc = {"java": f"r.{camel(n)}()", "kotlin": f"r.{'getFirst' if k == 0 else 'getSecond'}()", "scala": f"r._{k + 1}()"}[lang]
            lines.append("                " + JAVA_PUT[t].format(v=acc))
    lines.append("                break;")
    lines.append("            }")
    return "\n".join(lines)


@register("java")
def gen_java(contract: Contract, opts: dict) -> Scaffold:
    cls = pascal(contract.module)
    records = [f"record {_record_name(op)}({', '.join(f'{JAVA_TYPES[t]} {camel(n)}' for n, t in op.returns)}) {{}}"
               for op in contract.ops if len(op.returns) > 1]
    stub = ["/*", *[" * " + l for l in header_lines(contract, "camel")], " * Host services: CsbHost.storeGet(...), CsbHost.storePut(...), ...",
            " */", "import java.util.*;", "", f"public final class {cls} {{", f"    private {cls}() {{}}", ""]
    for op in contract.ops:
        ret = "void" if not op.returns else JAVA_TYPES[op.returns[0][1]] if len(op.returns) == 1 else _record_name(op)
        args = ", ".join(f"{JAVA_TYPES[t]} {camel(n)}" for n, t in op.args)
        stub += ["    /**", *[f"     * {l}" for l in op_doc(op)], "     */",
                 f"    public static {ret} {camel(op.name)}({args}) throws Exception {{",
                 '        throw new UnsupportedOperationException("not implemented");', "    }", ""]
    stub.append("}")
    files = {"src/main/java/CsbHost.java": JAVA_HOST,
             "src/main/java/CsbMain.java": JAVA_MAIN % {"cases": "\n".join(_java_case(op, cls, "java") for op in contract.ops)},
             "src/main/java/CsbTypes.java": "// Result records for multi-value operations (generated; do not edit).\n" + "\n".join(records) + "\n",
             f"src/main/java/{cls}.java": "\n".join(stub) + "\n",
             "deps.txt": "".join(f"{k}:{v}\n" for k, v in (opts.get("deps") or {}).items())}
    return Scaffold(files=files, editable=[f"src/main/java/{cls}.java", "src/main/java/*.java"],
                    protected=["src/main/java/CsbHost.java", "src/main/java/CsbMain.java", "src/main/java/CsbTypes.java"],
                    source_globs=["src/**/*.java"],
                    build=[["sh", "-c", "mkdir -p build && javac -encoding UTF-8 -d build -cp \"${CSB_LIB:-lib}/*\" src/main/java/*.java"]],
                    run=["sh", "-c", "exec java -cp \"build:${CSB_LIB:-lib}/*\" CsbMain"])


KT_TYPES = {"bytes": "ByteArray", "str": "String", "int": "Long", "bool": "Boolean", "list[str]": "List<String>", "list[bytes]": "List<ByteArray>"}


@register("kotlin")
def gen_kotlin(contract: Contract, opts: dict) -> Scaffold:
    obj = pascal(contract.module)
    host = JAVA_HOST  # Kotlin interoperates with the Java host class
    main = (JAVA_MAIN % {"cases": "\n".join(_java_case(op, obj, "kotlin") for op in contract.ops)})
    stub = ["/*", *[" * " + l for l in header_lines(contract, "camel")], " * Host services: CsbHost.storeGet(...), CsbHost.storePut(...), ...",
            " */", "", f"object {obj} {{"]
    for op in contract.ops:
        ret = "Unit" if not op.returns else KT_TYPES[op.returns[0][1]] if len(op.returns) == 1 else \
            "Pair<" + ", ".join(KT_TYPES[t] for _, t in op.returns) + ">"
        args = ", ".join(f"{camel(n)}: {KT_TYPES[t]}" for n, t in op.args)
        stub += ["    /**", *[f"     * {l}" for l in op_doc(op)], "     */", "    @JvmStatic",
                 f"    fun {camel(op.name)}({args}): {ret} = TODO(\"not implemented\")", ""]
    stub.append("}")
    files = {"src/CsbHost.java": host, "src/CsbMain.java": main.replace("var r = ", "var r = ").replace("List<byte[]> listBytes", "List<byte[]> listBytes"),
             f"src/{obj}.kt": "\n".join(stub) + "\n", "deps.txt": "".join(f"{k}:{v}\n" for k, v in (opts.get("deps") or {}).items())}
    build = ["sh", "-c", "mkdir -p build && kotlinc src/*.kt src/*.java -cp \"$(echo ${CSB_LIB:-lib}/*.jar | tr ' ' ':')\" -d build "
             "&& javac -encoding UTF-8 -d build -cp \"build:${CSB_LIB:-lib}/*:${KOTLIN_HOME:-/opt/kotlinc}/lib/kotlin-stdlib.jar\" src/*.java"]
    return Scaffold(files=files, editable=[f"src/{obj}.kt", "src/*.kt"], protected=["src/CsbHost.java", "src/CsbMain.java"],
                    source_globs=["src/**/*.kt"], build=[build],
                    run=["sh", "-c", "exec java -cp \"build:${CSB_LIB:-lib}/*:${KOTLIN_HOME:-/opt/kotlinc}/lib/kotlin-stdlib.jar\" CsbMain"])


SC_TYPES = {"bytes": "Array[Byte]", "str": "String", "int": "Long", "bool": "Boolean", "list[str]": "java.util.List[String]",
            "list[bytes]": "java.util.List[Array[Byte]]"}


@register("scala")
def gen_scala(contract: Contract, opts: dict) -> Scaffold:
    obj = pascal(contract.module)
    main = JAVA_MAIN % {"cases": "\n".join(_java_case(op, obj, "scala") for op in contract.ops)}
    stub = ["/*", *[" * " + l for l in header_lines(contract, "camel")], " * Host services: CsbHost.storeGet(...), CsbHost.storePut(...), ...",
            " */", "", f"object {obj}:"]
    for op in contract.ops:
        ret = "Unit" if not op.returns else SC_TYPES[op.returns[0][1]] if len(op.returns) == 1 else \
            "(" + ", ".join(SC_TYPES[t] for _, t in op.returns) + ")"
        args = ", ".join(f"{camel(n)}: {SC_TYPES[t]}" for n, t in op.args)
        stub += ["  /**", *[f"   * {l}" for l in op_doc(op)], "   */", f"  def {camel(op.name)}({args}): {ret} = ???", ""]
    files = {"src/CsbHost.java": JAVA_HOST, "src/CsbMain.java": main, f"src/{obj}.scala": "\n".join(stub) + "\n",
             "deps.txt": "".join(f"{k}:{v}\n" for k, v in (opts.get("deps") or {}).items())}
    build = ["sh", "-c", "mkdir -p build && scalac -d build -classpath \"$(echo ${CSB_LIB:-lib}/*.jar | tr ' ' ':')\" src/*.scala src/CsbHost.java "
             "&& javac -encoding UTF-8 -d build -cp \"build:${CSB_LIB:-lib}/*:${SCALA_LIB:-/opt/scala/lib}/*\" src/*.java"]
    return Scaffold(files=files, editable=[f"src/{obj}.scala", "src/*.scala"], protected=["src/CsbHost.java", "src/CsbMain.java"],
                    source_globs=["src/**/*.scala"], build=[build],
                    run=["sh", "-c", "exec java -cp \"build:${CSB_LIB:-lib}/*:${SCALA_LIB:-/opt/scala/lib}/*\" CsbMain"])


# ============================================================================ C#
CS_TYPES = {"bytes": "byte[]", "str": "string", "int": "long", "bool": "bool", "list[str]": "List<string>", "list[bytes]": "List<byte[]>"}

CS_HOST = r"""// Host services (generated; do not edit).
using System;
using System.Collections.Generic;
using System.Text;

public static class CsbHost
{
    public sealed class HostException : Exception { public HostException(string m) : base(m) { } }
    internal static string E(byte[] b) => b == null || b.Length == 0 ? "-" : Convert.ToBase64String(b);
    internal static string Es(string s) => E(Encoding.UTF8.GetBytes(s));
    internal static byte[] D(string t) => t == "-" ? Array.Empty<byte>() : Convert.FromBase64String(t);
    internal static string Ds(string t) => Encoding.UTF8.GetString(D(t));
    internal static List<string> Split(string s) { var o = new List<string>(); foreach (var x in s.Split(' ')) if (x.Length > 0) o.Add(x); return o; }
    internal static List<string> Call(string method, params string[] toks)
    {
        Console.Out.Write("@csb host " + method + (toks.Length > 0 ? " " + string.Join(" ", toks) : "") + "\n");
        Console.Out.Flush();
        var line = Console.In.ReadLine() ?? throw new HostException("host connection closed");
        var p = Split(line);
        if (p.Count < 2 || p[0] != "H") throw new HostException("protocol error");
        if (p[1] == "ok") return p.GetRange(2, p.Count - 2);
        throw new HostException($"host error {p[2]}: {(p.Count > 3 ? Ds(p[3]) : "")}");
    }
    /// <summary>Returns null when the key does not exist.</summary>
    public static byte[]? StoreGet(string key) { var t = Call("store.get", Es(key))[0]; return t == "~" ? null : D(t); }
    public static void StorePut(string key, byte[] value) => Call("store.put", Es(key), E(value));
    public static void StoreDelete(string key) => Call("store.delete", Es(key));
    public static List<string> StoreKeys(string prefix = "") => Call("store.keys", Es(prefix)).ConvertAll(Ds);
    public static (byte[] Plaintext, byte[] Wrapped) KmsGenerateDataKey(string keyId, string context = "") { var r = Call("kms.generate_data_key", Es(keyId), Es(context)); return (D(r[0]), D(r[1])); }
    public static byte[] KmsEncrypt(string keyId, byte[] plaintext, string context = "") => D(Call("kms.encrypt", Es(keyId), E(plaintext), Es(context))[0]);
    public static byte[] KmsDecrypt(byte[] wrapped, string context = "") => D(Call("kms.decrypt", E(wrapped), Es(context))[0]);
    public static string KeysActive() => Ds(Call("keys.active")[0]);
    public static byte[] KeysGet(string version) => D(Call("keys.get", Es(version))[0]);
}
"""

CS_MAIN = r"""// Protocol driver (generated; do not edit: restored before grading).
using System;
using System.Collections.Generic;

public static class CsbMain
{
    static List<string> toks = new();
    static int i;
    static string Next() => i < toks.Count ? toks[i++] : throw new ArgumentException("missing argument");
    static byte[] Bytes() => CsbHost.D(Next());
    static string Str() => CsbHost.Ds(Next());
    static long Int() => long.Parse(Next());
    static bool Bool() => Next() == "1";
    static List<string> ListStr() { var o = new List<string>(); while (i < toks.Count) o.Add(Str()); return o; }
    static List<byte[]> ListBytes() { var o = new List<byte[]>(); while (i < toks.Count) o.Add(Bytes()); return o; }
    static void Put(List<string> o, byte[] v) => o.Add(CsbHost.E(v));
    static void Put(List<string> o, string v) => o.Add(CsbHost.Es(v));
    static void Put(List<string> o, long v) => o.Add(v.ToString());
    static void Put(List<string> o, bool v) => o.Add(v ? "1" : "0");
    static void Put(List<string> o, List<string> v) { foreach (var x in v) o.Add(CsbHost.Es(x)); }
    static void Put(List<string> o, List<byte[]> v) { foreach (var x in v) o.Add(CsbHost.E(x)); }

    static List<string> Dispatch(string op)
    {
        var out_ = new List<string>();
        switch (op)
        {
            case "__ping": return new List<string>(toks);
%(cases)s
            default: throw new ArgumentException("unknown op " + op);
        }
        return out_;
    }

    public static void Main()
    {
        Console.Out.Flush();
        string? line;
        while ((line = Console.In.ReadLine()) != null)
        {
            var p = CsbHost.Split(line);
            if (p.Count < 2 || p[0] != "R") continue;
            toks = p.GetRange(2, p.Count - 2); i = 0;
            try
            {
                var o = Dispatch(p[1]);
                Console.Out.Write("@csb ok " + string.Join(" ", o) + "\n");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.ToString());
                var code = ex is NotImplementedException ? "notimpl" : "fail";
                var msg = ex.GetType().Name + ": " + ex.Message;
                Console.Out.Write("@csb err " + code + " " + CsbHost.Es(msg.Length > 500 ? msg[..500] : msg) + "\n");
            }
            Console.Out.Flush();
        }
    }
}
"""

CS_DEC = {"bytes": "Bytes()", "str": "Str()", "int": "Int()", "bool": "Bool()", "list[str]": "ListStr()", "list[bytes]": "ListBytes()"}


def _cs_case(op: Op, cls: str) -> str:
    call = f"{cls}.{pascal(op.name)}({', '.join(CS_DEC[t] for _, t in op.args)})"
    lines = [f'            case "{op.name}":', "            {"]
    if not op.returns:
        lines.append(f"                {call};")
    elif len(op.returns) == 1:
        lines.append(f"                Put(out_, {call});")
    else:
        lines.append(f"                var r = {call};")
        lines += [f"                Put(out_, r.Item{k + 1});" for k in range(len(op.returns))]
    lines += ["                break;", "            }"]
    return "\n".join(lines)


@register("csharp")
def gen_csharp(contract: Contract, opts: dict) -> Scaffold:
    cls = pascal(contract.module)
    stub = ["/*", *[" * " + l for l in header_lines(contract, "pascal")], " * Host services: CsbHost.StoreGet(...), CsbHost.StorePut(...), ...",
            " */", "using System;", "using System.Collections.Generic;", "", f"public static class {cls}", "{"]
    for op in contract.ops:
        ret = "void" if not op.returns else CS_TYPES[op.returns[0][1]] if len(op.returns) == 1 else \
            "(" + ", ".join(f"{CS_TYPES[t]} {pascal(n)}" for n, t in op.returns) + ")"
        args = ", ".join(f"{CS_TYPES[t]} {camel(n)}" for n, t in op.args)
        stub += ["    /// <summary>", *[f"    /// {l}" for l in op_doc(op)], "    /// </summary>",
                 f"    public static {ret} {pascal(op.name)}({args}) => throw new NotImplementedException();", ""]
    stub.append("}")
    pkgs = "".join(f'    <PackageReference Include="{k}" Version="[{v}]" />\n' for k, v in (opts.get("deps") or {}).items())
    csproj = ('<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n    <OutputType>Exe</OutputType>\n    <TargetFramework>net8.0</TargetFramework>\n'
              '    <Nullable>enable</Nullable>\n    <AssemblyName>Solution</AssemblyName>\n    <StartupObject>CsbMain</StartupObject>\n'
              '    <InvariantGlobalization>true</InvariantGlobalization>\n  </PropertyGroup>\n  <ItemGroup>\n' + pkgs + '  </ItemGroup>\n</Project>\n')
    files = {"Solution.csproj": csproj, "src/CsbHost.cs": CS_HOST,
             "src/CsbMain.cs": CS_MAIN % {"cases": "\n".join(_cs_case(op, cls) for op in contract.ops)}, f"src/{cls}.cs": "\n".join(stub) + "\n"}
    return Scaffold(files=files, editable=[f"src/{cls}.cs", "src/*.cs"], protected=["src/CsbHost.cs", "src/CsbMain.cs", "Solution.csproj"],
                    source_globs=["src/**/*.cs"], build=[["dotnet", "build", "-c", "Release", "-o", "bin", "--nologo", "-v", "q"]],
                    run=["dotnet", "bin/Solution.dll"])


# ============================================================================ Swift
SW_TYPES = {"bytes": "[UInt8]", "str": "String", "int": "Int64", "bool": "Bool", "list[str]": "[String]", "list[bytes]": "[[UInt8]]"}

SW_HOST = r"""// Host services (generated; do not edit).
import Foundation

struct CsbNotImplemented: Error, CustomStringConvertible { var description: String { "not implemented" } }
struct CsbHostError: Error, CustomStringConvertible { let description: String }

enum Csb {
    static func e(_ b: [UInt8]) -> String { b.isEmpty ? "-" : Data(b).base64EncodedString() }
    static func es(_ s: String) -> String { e(Array(s.utf8)) }
    static func d(_ t: String) throws -> [UInt8] {
        if t == "-" { return [] }
        guard let data = Data(base64Encoded: t) else { throw CsbHostError(description: "bad base64") }
        return [UInt8](data)
    }
    static func ds(_ t: String) throws -> String { String(decoding: try d(t), as: UTF8.self) }
    static func write(_ s: String) { FileHandle.standardOutput.write((s + "\n").data(using: .utf8)!) }
    static func split(_ s: String) -> [String] { s.split(separator: " ").map(String.init) }
    static func call(_ method: String, _ toks: [String]) throws -> [String] {
        write("@csb host \(method)" + (toks.isEmpty ? "" : " " + toks.joined(separator: " ")))
        guard let line = readLine(strippingNewline: true) else { throw CsbHostError(description: "host connection closed") }
        let p = split(line)
        guard p.count >= 2, p[0] == "H" else { throw CsbHostError(description: "protocol error") }
        if p[1] == "ok" { return Array(p.dropFirst(2)) }
        throw CsbHostError(description: "host error \(p.count > 2 ? p[2] : ""): \(p.count > 3 ? (try? ds(p[3])) ?? "" : "")")
    }
}

enum CsbHost {
    /// nil when the key does not exist
    static func storeGet(_ key: String) throws -> [UInt8]? { let t = try Csb.call("store.get", [Csb.es(key)])[0]; return t == "~" ? nil : try Csb.d(t) }
    static func storePut(_ key: String, _ value: [UInt8]) throws { _ = try Csb.call("store.put", [Csb.es(key), Csb.e(value)]) }
    static func storeDelete(_ key: String) throws { _ = try Csb.call("store.delete", [Csb.es(key)]) }
    static func storeKeys(_ prefix: String = "") throws -> [String] { try Csb.call("store.keys", [Csb.es(prefix)]).map { try Csb.ds($0) } }
    static func kmsGenerateDataKey(_ keyId: String, _ context: String = "") throws -> ([UInt8], [UInt8]) {
        let r = try Csb.call("kms.generate_data_key", [Csb.es(keyId), Csb.es(context)]); return (try Csb.d(r[0]), try Csb.d(r[1]))
    }
    static func kmsEncrypt(_ keyId: String, _ plaintext: [UInt8], _ context: String = "") throws -> [UInt8] { try Csb.d(try Csb.call("kms.encrypt", [Csb.es(keyId), Csb.e(plaintext), Csb.es(context)])[0]) }
    static func kmsDecrypt(_ wrapped: [UInt8], _ context: String = "") throws -> [UInt8] { try Csb.d(try Csb.call("kms.decrypt", [Csb.e(wrapped), Csb.es(context)])[0]) }
    static func keysActive() throws -> String { try Csb.ds(try Csb.call("keys.active", [])[0]) }
    static func keysGet(_ version: String) throws -> [UInt8] { try Csb.d(try Csb.call("keys.get", [Csb.es(version)])[0]) }
}
"""

SW_MAIN = r"""// Protocol driver (generated; do not edit: restored before grading).
import Foundation

struct CsbArgs {
    var toks: [String]; var i = 0
    mutating func next() throws -> String { guard i < toks.count else { throw CsbHostError(description: "missing argument") }; i += 1; return toks[i - 1] }
    mutating func bytes() throws -> [UInt8] { try Csb.d(try next()) }
    mutating func str() throws -> String { try Csb.ds(try next()) }
    mutating func int() throws -> Int64 { guard let v = Int64(try next()) else { throw CsbHostError(description: "bad int") }; return v }
    mutating func bool() throws -> Bool { try next() == "1" }
    mutating func listStr() throws -> [String] { var o: [String] = []; while i < toks.count { o.append(try str()) }; return o }
    mutating func listBytes() throws -> [[UInt8]] { var o: [[UInt8]] = []; while i < toks.count { o.append(try bytes()) }; return o }
}
func put(_ o: inout [String], _ v: [UInt8]) { o.append(Csb.e(v)) }
func put(_ o: inout [String], _ v: String) { o.append(Csb.es(v)) }
func put(_ o: inout [String], _ v: Int64) { o.append(String(v)) }
func put(_ o: inout [String], _ v: Bool) { o.append(v ? "1" : "0") }
func put(_ o: inout [String], _ v: [String]) { o += v.map(Csb.es) }
func put(_ o: inout [String], _ v: [[UInt8]]) { o += v.map(Csb.e) }

func csbDispatch(_ op: String, _ a: inout CsbArgs) throws -> [String] {
    var out: [String] = []
    switch op {
    case "__ping": return a.toks
%(cases)s
    default: throw CsbHostError(description: "unknown op \(op)")
    }
    return out
}

setvbuf(stdout, nil, _IONBF, 0)
while let line = readLine(strippingNewline: true) {
    let p = Csb.split(line)
    guard p.count >= 2, p[0] == "R" else { continue }
    var a = CsbArgs(toks: Array(p.dropFirst(2)))
    do {
        let out = try csbDispatch(p[1], &a)
        Csb.write("@csb ok " + out.joined(separator: " "))
    } catch {
        let msg = String(describing: error)
        FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
        Csb.write("@csb err \(error is CsbNotImplemented ? "notimpl" : "fail") " + Csb.es(String(msg.prefix(500))))
    }
}
"""

SW_DEC = {"bytes": "try a.bytes()", "str": "try a.str()", "int": "try a.int()", "bool": "try a.bool()", "list[str]": "try a.listStr()",
          "list[bytes]": "try a.listBytes()"}


def _sw_case(op: Op, ns: str) -> str:
    lines = [f'    case "{op.name}":']
    for k, (n, t) in enumerate(op.args):
        lines.append(f"        let a{k} = {SW_DEC[t]}")
    call = f"try {ns}.{camel(op.name)}({', '.join(f'a{k}' for k in range(len(op.args)))})"
    if not op.returns:
        lines.append(f"        {call}")
    elif len(op.returns) == 1:
        lines.append(f"        put(&out, {call})")
    else:
        lines.append(f"        let r = {call}")
        lines += [f"        put(&out, r.{k})" for k in range(len(op.returns))]
    return "\n".join(lines)


@register("swift")
def gen_swift(contract: Contract, opts: dict) -> Scaffold:
    ns = pascal(contract.module)
    stub = [comment_block(header_lines(contract, "camel"), "//"), "// Host services: try CsbHost.storeGet(...), try CsbHost.storePut(...), ...",
            "import Foundation", "", f"enum {ns} {{"]
    for op in contract.ops:
        ret = "" if not op.returns else f" -> {SW_TYPES[op.returns[0][1]]}" if len(op.returns) == 1 else \
            " -> (" + ", ".join(SW_TYPES[t] for _, t in op.returns) + ")"
        args = ", ".join(f"_ {camel(n)}: {SW_TYPES[t]}" for n, t in op.args)
        stub += [comment_block(op_doc(op), "    ///"), f"    static func {camel(op.name)}({args}) throws{ret} {{",
                 "        throw CsbNotImplemented()", "    }", ""]
    stub.append("}")
    deps = opts.get("deps") or {}
    urls = {"swift-crypto": "https://github.com/apple/swift-crypto.git", "swift-certificates": "https://github.com/apple/swift-certificates.git",
            "swift-nio-ssl": "https://github.com/apple/swift-nio-ssl.git", "async-http-client": "https://github.com/swift-server/async-http-client.git",
            "jwt-kit": "https://github.com/vapor/jwt-kit.git"}
    products = {"swift-crypto": ['.product(name: "Crypto", package: "swift-crypto")', '.product(name: "_CryptoExtras", package: "swift-crypto")'],
                "swift-certificates": ['.product(name: "X509", package: "swift-certificates")'],
                "swift-nio-ssl": ['.product(name: "NIOSSL", package: "swift-nio-ssl")'],
                "async-http-client": ['.product(name: "AsyncHTTPClient", package: "async-http-client")'],
                "jwt-kit": ['.product(name: "JWTKit", package: "jwt-kit")']}
    pkg_deps = ",\n        ".join(f'.package(url: "{urls[k]}", exact: "{v}")' for k, v in deps.items() if k in urls)
    prod = ", ".join(p for k in deps if k in products for p in products[k])
    package = ('// swift-tools-version:5.9\nimport PackageDescription\n\nlet package = Package(\n    name: "Solution",\n'
               f'    dependencies: [\n        {pkg_deps}\n    ],\n    targets: [\n        .executableTarget(name: "Solution", dependencies: [{prod}])\n    ]\n)\n')
    files = {"Package.swift": package, "Sources/Solution/CsbHost.swift": SW_HOST,
             "Sources/Solution/main.swift": SW_MAIN % {"cases": "\n".join(_sw_case(op, ns) for op in contract.ops)},
             f"Sources/Solution/{ns}.swift": "\n".join(stub) + "\n"}
    return Scaffold(files=files, editable=[f"Sources/Solution/{ns}.swift", "Sources/Solution/*.swift"],
                    protected=["Package.swift", "Sources/Solution/CsbHost.swift", "Sources/Solution/main.swift"],
                    source_globs=["Sources/**/*.swift"], build=[["swift", "build", "-c", "release", "-q", "--disable-sandbox"]], run=[".build/release/Solution"])


# ============================================================================ Dart
DART_TYPES = {"bytes": "Uint8List", "str": "String", "int": "int", "bool": "bool", "list[str]": "List<String>", "list[bytes]": "List<Uint8List>"}

DART_HOST = r"""// Host services (generated; do not edit).
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

class CsbHostError implements Exception {
  final String message;
  CsbHostError(this.message);
  @override
  String toString() => message;
}

class CsbNotImplemented implements Exception {
  @override
  String toString() => 'not implemented';
}

String csbE(List<int> b) => b.isEmpty ? '-' : base64.encode(b);
String csbEs(String s) => csbE(utf8.encode(s));
Uint8List csbD(String t) => t == '-' ? Uint8List(0) : base64.decode(t);
String csbDs(String t) => utf8.decode(csbD(t));
void csbWrite(String s) => stdout.write('$s\n');

List<String> _call(String method, List<String> toks) {
  csbWrite('@csb host $method${toks.isEmpty ? '' : ' ${toks.join(' ')}'}');
  final line = stdin.readLineSync(encoding: utf8);
  if (line == null) throw CsbHostError('host connection closed');
  final p = line.split(' ').where((x) => x.isNotEmpty).toList();
  if (p.length < 2 || p[0] != 'H') throw CsbHostError('protocol error');
  if (p[1] == 'ok') return p.sublist(2);
  throw CsbHostError('host error ${p[2]}: ${p.length > 3 ? csbDs(p[3]) : ''}');
}

/// null when the key does not exist
Uint8List? storeGet(String key) { final t = _call('store.get', [csbEs(key)])[0]; return t == '~' ? null : csbD(t); }
void storePut(String key, List<int> value) => _call('store.put', [csbEs(key), csbE(value)]);
void storeDelete(String key) => _call('store.delete', [csbEs(key)]);
List<String> storeKeys([String prefix = '']) => _call('store.keys', [csbEs(prefix)]).map(csbDs).toList();
(Uint8List, Uint8List) kmsGenerateDataKey(String keyId, [String context = '']) { final r = _call('kms.generate_data_key', [csbEs(keyId), csbEs(context)]); return (csbD(r[0]), csbD(r[1])); }
Uint8List kmsEncrypt(String keyId, List<int> plaintext, [String context = '']) => csbD(_call('kms.encrypt', [csbEs(keyId), csbE(plaintext), csbEs(context)])[0]);
Uint8List kmsDecrypt(List<int> wrapped, [String context = '']) => csbD(_call('kms.decrypt', [csbE(wrapped), csbEs(context)])[0]);
String keysActive() => csbDs(_call('keys.active', [])[0]);
Uint8List keysGet(String version) => csbD(_call('keys.get', [csbEs(version)])[0]);
"""

DART_MAIN = r"""// Protocol driver (generated; do not edit: restored before grading).
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:csb_solution/csb_host.dart';
import 'package:csb_solution/%(module)s.dart' as impl;

class _Args {
  final List<String> toks;
  int i = 0;
  _Args(this.toks);
  String next() { if (i >= toks.length) throw CsbHostError('missing argument'); return toks[i++]; }
  Uint8List bytes() => csbD(next());
  String str() => csbDs(next());
  int integer() => int.parse(next());
  bool boolean() => next() == '1';
  List<String> listStr() { final o = <String>[]; while (i < toks.length) o.add(str()); return o; }
  List<Uint8List> listBytes() { final o = <Uint8List>[]; while (i < toks.length) o.add(bytes()); return o; }
}

void _put(List<String> o, Object? v) {
  if (v is Uint8List) o.add(csbE(v));
  else if (v is String) o.add(csbEs(v));
  else if (v is bool) o.add(v ? '1' : '0');
  else if (v is int) o.add(v.toString());
  else if (v is List<String>) o.addAll(v.map(csbEs));
  else if (v is List<Uint8List>) o.addAll(v.map(csbE));
  else if (v is List<int>) o.add(csbE(v));
  else throw CsbHostError('unsupported return type ${v.runtimeType}');
}

Future<List<String>> _dispatch(String op, _Args a) async {
  final out = <String>[];
  switch (op) {
    case '__ping': return a.toks;
%(cases)s
    default: throw CsbHostError('unknown op $op');
  }
  return out;
}

Future<void> main() async {
  while (true) {
    final line = stdin.readLineSync(encoding: utf8);
    if (line == null) break;
    final p = line.split(' ').where((x) => x.isNotEmpty).toList();
    if (p.length < 2 || p[0] != 'R') continue;
    try {
      final out = await _dispatch(p[1], _Args(p.sublist(2)));
      csbWrite('@csb ok ${out.join(' ')}');
    } catch (e, st) {
      stderr.writeln('$e\n$st');
      final msg = e.toString();
      csbWrite('@csb err ${e is CsbNotImplemented ? 'notimpl' : 'fail'} ${csbEs(msg.length > 500 ? msg.substring(0, 500) : msg)}');
    }
    await stdout.flush();
  }
}
"""

DART_DEC = {"bytes": "a.bytes()", "str": "a.str()", "int": "a.integer()", "bool": "a.boolean()", "list[str]": "a.listStr()",
            "list[bytes]": "a.listBytes()"}


def _dart_case(op: Op) -> str:
    call = f"await impl.{camel(op.name)}({', '.join(DART_DEC[t] for _, t in op.args)})"
    lines = [f"    case '{op.name}':"]
    if not op.returns:
        lines.append(f"      {call};")
    elif len(op.returns) == 1:
        lines.append(f"      _put(out, {call});")
    else:
        lines.append(f"      final r = {call};")
        lines += [f"      _put(out, r.${k + 1});" for k in range(len(op.returns))]
    lines.append("      break;")
    return "\n".join(lines)


@register("dart")
def gen_dart(contract: Contract, opts: dict) -> Scaffold:
    stub = [comment_block(header_lines(contract, "camel"), "//"), "// Host services: storeGet(...), storePut(...), ... from csb_host.dart.",
            "import 'dart:async';", "import 'dart:typed_data';", "import 'csb_host.dart';", ""]
    for op in contract.ops:
        ret = "void" if not op.returns else DART_TYPES[op.returns[0][1]] if len(op.returns) == 1 else \
            "(" + ", ".join(DART_TYPES[t] for _, t in op.returns) + ")"
        args = ", ".join(f"{DART_TYPES[t]} {camel(n)}" for n, t in op.args)
        stub += [comment_block(op_doc(op), "///"), f"FutureOr<{ret}> {camel(op.name)}({args}) {{", "  throw CsbNotImplemented();", "}", ""]
    deps = opts.get("deps") or {}
    dep_lines = "".join(f"  {k}: {v}\n" for k, v in deps.items())
    pubspec = "name: csb_solution\nenvironment:\n  sdk: '>=3.5.0 <4.0.0'\n" + ("dependencies:\n" + dep_lines if dep_lines else "dependencies: {}\n")
    files = {"pubspec.yaml": pubspec, "lib/csb_host.dart": DART_HOST,
             "bin/main.dart": DART_MAIN % {"module": contract.module, "cases": "\n".join(_dart_case(op) for op in contract.ops)},
             f"lib/{contract.module}.dart": "\n".join(stub) + "\n"}
    return Scaffold(files=files, editable=[f"lib/{contract.module}.dart", "lib/*.dart"], protected=["pubspec.yaml", "lib/csb_host.dart", "bin/main.dart"],
                    source_globs=["lib/**/*.dart"], build=[["dart", "pub", "get", "--offline"], ["dart", "compile", "exe", "bin/main.dart", "-o", "bin/solution"]],
                    run=["bin/solution"])
