"""Driver self-test: a contract that exercises every wire type, host calls and error
paths, with a tiny implementation per language. `csb selftest-drivers` builds each
language scaffold and checks the protocol end to end."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from ..families.base import Contract, Op
from ..host import HostServices
from ..protocol import SolutionProcess
from . import generator

SELFTEST = Contract(
    module="selftest",
    summary="Driver self-test.",
    ops=[
        Op("echo_all", [("data", "bytes"), ("text", "str"), ("n", "int"), ("flag", "bool")], [("data_out", "bytes"), ("text_out", "str")],
           "Return data unchanged and text + ':' + n + ':' + ('T' if flag else 'F')."),
        Op("split", [("text", "str")], [("parts", "list[str]")], "Split on commas (empty string -> empty list)."),
        Op("remember", [("key", "str"), ("value", "bytes")], [("stored", "bytes")], "store_put then store_get."),
        Op("fail_op", [], [("ok", "bool")], "Always raise an error 'boom'."),
    ],
    host=["store"],
)

IMPLS: dict[str, dict[str, str]] = {
    "python": {"src/selftest.py": '''import csb_host


def echo_all(data, text, n, flag):
    return data, f"{text}:{n}:{'T' if flag else 'F'}"


def split(text):
    return text.split(",") if text else []


def remember(key, value):
    csb_host.store_put(key, value)
    return csb_host.store_get(key)


def fail_op():
    raise ValueError("boom")
'''},
    "javascript": {"src/selftest.js": '''const host = require('./csb_host');
async function echoAll(data, text, n, flag) { return [data, `${text}:${n}:${flag ? 'T' : 'F'}`]; }
async function split(text) { return text ? text.split(',') : []; }
async function remember(key, value) { await host.storePut(key, value); return host.storeGet(key); }
async function failOp() { throw new Error('boom'); }
module.exports = { echoAll, split, remember, failOp };
'''},
    "typescript": {"src/selftest.ts": '''import * as host from './csb_host';
export async function echoAll(data: Buffer, text: string, n: number, flag: boolean): Promise<[Buffer, string]> { return [data, `${text}:${n}:${flag ? 'T' : 'F'}`]; }
export async function split(text: string): Promise<string[]> { return text ? text.split(',') : []; }
export async function remember(key: string, value: Buffer): Promise<Buffer> { await host.storePut(key, value); return (await host.storeGet(key))!; }
export async function failOp(): Promise<boolean> { throw new Error('boom'); }
'''},
    "go": {"solution.go": '''package main

import (
	"errors"
	"fmt"
	"strings"
)

func echoAll(data []byte, text string, n int64, flag bool) ([]byte, string, error) {
	f := "F"
	if flag {
		f = "T"
	}
	return data, fmt.Sprintf("%s:%d:%s", text, n, f), nil
}

func split(text string) ([]string, error) {
	if text == "" {
		return []string{}, nil
	}
	return strings.Split(text, ","), nil
}

func remember(key string, value []byte) ([]byte, error) {
	if err := hostStorePut(key, value); err != nil {
		return nil, err
	}
	return hostStoreGet(key)
}

func failOp() (bool, error) { return false, errors.New("boom") }
'''},
    "rust": {"src/solution.rs": '''use crate::host;
pub fn echo_all(data: Vec<u8>, text: String, n: i64, flag: bool) -> Result<(Vec<u8>, String), String> {
    Ok((data, format!("{}:{}:{}", text, n, if flag { "T" } else { "F" })))
}
pub fn split(text: String) -> Result<Vec<String>, String> {
    Ok(if text.is_empty() { vec![] } else { text.split(',').map(String::from).collect() })
}
pub fn remember(key: String, value: Vec<u8>) -> Result<Vec<u8>, String> {
    host::store_put(&key, &value)?;
    Ok(host::store_get(&key)?.unwrap_or_default())
}
pub fn fail_op() -> Result<bool, String> { Err("boom".into()) }
'''},
    "c": {"src/solution.c": '''#include "csb.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int selftest_echo_all(const csb_bytes *data, const char *text, int64_t n, bool flag, csb_bytes *out_data_out, char **out_text_out) {
    *out_data_out = csb_bytes_copy(data->data, data->len);
    char *s = malloc(strlen(text) + 40);
    sprintf(s, "%s:%lld:%s", text, (long long)n, flag ? "T" : "F");
    *out_text_out = s;
    return CSB_OK;
}
int selftest_split(const char *text, csb_strlist *out_parts) {
    out_parts->len = 0; out_parts->items = malloc((strlen(text) + 1) * sizeof(char *));
    if (!*text) return CSB_OK;
    const char *start = text;
    for (const char *p = text;; p++) {
        if (*p == ',' || *p == 0) {
            size_t n = (size_t)(p - start); char *s = malloc(n + 1); memcpy(s, start, n); s[n] = 0;
            out_parts->items[out_parts->len++] = s; start = p + 1;
            if (*p == 0) break;
        }
    }
    return CSB_OK;
}
int selftest_remember(const char *key, const csb_bytes *value, csb_bytes *out_stored) {
    bool found;
    if (csb_store_put(key, value)) return CSB_ERR;
    return csb_store_get(key, out_stored, &found);
}
int selftest_fail_op(bool *out_ok) { (void)out_ok; csb_fail("boom"); return CSB_ERR; }
'''},
    "cpp": {"src/solution.cpp": '''#include "csb.hpp"
#include <sstream>
namespace solution {
std::pair<csb::Bytes, std::string> echo_all(const csb::Bytes& data, const std::string& text, int64_t n, bool flag) {
    return {data, text + ":" + std::to_string(n) + ":" + (flag ? "T" : "F")};
}
std::vector<std::string> split(const std::string& text) {
    std::vector<std::string> out; if (text.empty()) return out;
    std::stringstream ss(text); std::string item; while (std::getline(ss, item, ',')) out.push_back(item);
    if (!text.empty() && text.back() == ',') out.push_back("");
    return out;
}
csb::Bytes remember(const std::string& key, const csb::Bytes& value) { csb::store_put(key, value); return csb::store_get(key).value(); }
bool fail_op() { throw std::runtime_error("boom"); }
}
'''},
    "java": {"src/main/java/Selftest.java": '''import java.util.*;
public final class Selftest {
    public static SelftestEchoHolder dummy;
    public static EchoAllResult echoAll(byte[] data, String text, long n, boolean flag) { return new EchoAllResult(data, text + ":" + n + ":" + (flag ? "T" : "F")); }
    public static List<String> split(String text) { return text.isEmpty() ? new ArrayList<>() : Arrays.asList(text.split(",", -1)); }
    public static byte[] remember(String key, byte[] value) { CsbHost.storePut(key, value); return CsbHost.storeGet(key); }
    public static boolean failOp() { throw new IllegalStateException("boom"); }
}
class SelftestEchoHolder {}
'''},
    "kotlin": {"src/Selftest.kt": '''object Selftest {
    @JvmStatic fun echoAll(data: ByteArray, text: String, n: Long, flag: Boolean): Pair<ByteArray, String> = Pair(data, "$text:$n:${if (flag) "T" else "F"}")
    @JvmStatic fun split(text: String): List<String> = if (text.isEmpty()) listOf() else text.split(",")
    @JvmStatic fun remember(key: String, value: ByteArray): ByteArray { CsbHost.storePut(key, value); return CsbHost.storeGet(key)!! }
    @JvmStatic fun failOp(): Boolean = throw IllegalStateException("boom")
}
'''},
    "scala": {"src/Selftest.scala": '''object Selftest:
  def echoAll(data: Array[Byte], text: String, n: Long, flag: Boolean): (Array[Byte], String) = (data, s"$text:$n:${if flag then "T" else "F"}")
  def split(text: String): java.util.List[String] = java.util.Arrays.asList((if text.isEmpty then Array.empty[String] else text.split(",", -1))*)
  def remember(key: String, value: Array[Byte]): Array[Byte] = { CsbHost.storePut(key, value); CsbHost.storeGet(key) }
  def failOp(): Boolean = throw new IllegalStateException("boom")
'''},
    "csharp": {"src/Selftest.cs": '''using System;
using System.Collections.Generic;
public static class Selftest
{
    public static (byte[] DataOut, string TextOut) EchoAll(byte[] data, string text, long n, bool flag) => (data, $"{text}:{n}:{(flag ? "T" : "F")}");
    public static List<string> Split(string text) => text.Length == 0 ? new List<string>() : new List<string>(text.Split(','));
    public static byte[] Remember(string key, byte[] value) { CsbHost.StorePut(key, value); return CsbHost.StoreGet(key)!; }
    public static bool FailOp() => throw new InvalidOperationException("boom");
}
'''},
    "swift": {"Sources/Solution/Selftest.swift": '''import Foundation
enum Selftest {
    static func echoAll(_ data: [UInt8], _ text: String, _ n: Int64, _ flag: Bool) throws -> ([UInt8], String) { (data, "\\(text):\\(n):\\(flag ? "T" : "F")") }
    static func split(_ text: String) throws -> [String] { text.isEmpty ? [] : text.split(separator: ",", omittingEmptySubsequences: false).map(String.init) }
    static func remember(_ key: String, _ value: [UInt8]) throws -> [UInt8] { try CsbHost.storePut(key, value); return try CsbHost.storeGet(key) ?? [] }
    static func failOp() throws -> Bool { throw CsbHostError(description: "boom") }
}
'''},
    "php": {"src/selftest.php": '''<?php
function echo_(...$a) {}
function echo_all(string $data, string $text, int $n, bool $flag): array { return [$data, "$text:$n:" . ($flag ? 'T' : 'F')]; }
function split(string $text): array { return $text === '' ? [] : explode(',', $text); }
function remember(string $key, string $value): string { store_put($key, $value); return store_get($key); }
function fail_op(): bool { throw new RuntimeException('boom'); }
'''},
    "ruby": {"src/selftest.rb": '''require 'csb_host'
module Selftest
  module_function
  def echo(data, text, n, flag) = [data, "#{text}:#{n}:#{flag ? 'T' : 'F'}"]
  def split(text) = text.empty? ? [] : text.split(',', -1)
  def remember(key, value)
    CsbHost.store_put(key, value)
    CsbHost.store_get(key)
  end
  def fail_op = raise('boom')
end
'''.replace("def echo(data, text, n, flag) = [data, \"#{text}:#{n}:#{flag ? 'T' : 'F'}\"]",
            "def echo_all(data, text, n, flag); [data, \"#{text}:#{n}:#{flag ? 'T' : 'F'}\"]; end")
       .replace("def split(text) = text.empty? ? [] : text.split(',', -1)", "def split(text); text.empty? ? [] : text.split(',', -1); end")
       .replace("def fail_op = raise('boom')", "def fail_op; raise('boom'); end")},
    "dart": {"lib/selftest.dart": '''import 'dart:typed_data';
import 'csb_host.dart';
(Uint8List, String) echoAll(Uint8List data, String text, int n, bool flag) => (data, '$text:$n:${flag ? 'T' : 'F'}');
List<String> split(String text) => text.isEmpty ? <String>[] : text.split(',');
Uint8List remember(String key, Uint8List value) { storePut(key, value); return storeGet(key)!; }
bool failOp() => throw StateError('boom');
'''},
    "r": {"src/selftest.R": '''echo_all <- function(data, text, n, flag) list(data, paste0(text, ":", format(n, scientific = FALSE), ":", if (flag) "T" else "F"))
split <- function(text) if (nchar(text) == 0) character(0) else strsplit(text, ",", fixed = TRUE)[[1]]
remember <- function(key, value) { store_put(key, value); store_get(key) }
fail_op <- function() stop("boom")
'''},
    "julia": {"src/selftest.jl": '''echo_all(data, text, n, flag) = (data, string(text, ":", n, ":", flag ? "T" : "F"))
split(text) = isempty(text) ? String[] : String.(Base.split(text, ","))
remember(key, value) = (store_put(key, value); store_get(key))
fail_op() = error("boom")
'''},
    "lua": {"src/selftest.lua": '''local host = require('csb_host')
local M = {}
function M.echo_all(data, text, n, flag) return data, text .. ':' .. string.format('%d', n) .. ':' .. (flag and 'T' or 'F') end
function M.split(text) local out = {}; if text == '' then return out end; for part in (text .. ','):gmatch('([^,]*),') do out[#out + 1] = part end; return out end
function M.remember(key, value) host.store_put(key, value); return host.store_get(key) end
function M.fail_op() error('boom') end
return M
'''},
    "perl": {"src/Selftest.pm": '''package Selftest;
use strict; use warnings;
use CsbHost qw(store_get store_put);
sub echo_all { my ($data, $text, $n, $flag) = @_; return ($data, "$text:$n:" . ($flag ? 'T' : 'F')) }
sub split { my ($text) = @_; return [ $text eq '' ? () : CORE::split(/,/, $text, -1) ] }
sub remember { my ($key, $value) = @_; store_put($key, $value); return store_get($key) }
sub fail_op { die "boom\\n" }
1;
'''},
    "elixir": {"lib/selftest.ex": '''defmodule Selftest do
  def echo_all(data, text, n, flag), do: {data, "#{text}:#{n}:#{if flag, do: "T", else: "F"}"}
  def split(""), do: []
  def split(text), do: String.split(text, ",")
  def remember(key, value) do
    Csb.Host.store_put(key, value)
    Csb.Host.store_get(key)
  end
  def fail_op(), do: raise("boom")
end
'''},
}
IMPLS["java"]["src/main/java/Selftest.java"] = IMPLS["java"]["src/main/java/Selftest.java"].replace(
    "    public static SelftestEchoHolder dummy;\n", "").replace("class SelftestEchoHolder {}\n", "")
IMPLS["php"]["src/selftest.php"] = IMPLS["php"]["src/selftest.php"].replace("function echo_(...$a) {}\n", "")


def check(lang: str, opts: dict | None = None, keep: Path | None = None, docker: bool = False) -> list[str]:
    """Build the self-test scaffold for `lang` and run protocol checks. Returns problems (empty = pass)."""
    from ..sandbox import Sandbox
    sandbox = Sandbox.for_instance("docker", lang, "selftest") if docker else None
    scaffold = generator(lang)(SELFTEST, sandbox.codegen_opts() if docker else (opts or {}))
    repo = Path(keep or tempfile.mkdtemp(prefix=f"csb-selftest-{lang}-"))
    files = dict(scaffold.files)
    files.update(IMPLS[lang])
    for rel, content in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(content)
    problems = []
    if docker:
        ok, log = sandbox.build(scaffold, repo, timeout=900)
        if not ok:
            return [f"docker build failed:\n{log[-3000:]}"]
        cmd, cwd, env, on_stop = sandbox.launch(scaffold, repo, repo, {})
    else:
        for c in scaffold.build:
            p = subprocess.run(c, cwd=repo, capture_output=True, text=True, timeout=900)
            if p.returncode != 0:
                return [f"build failed: {' '.join(c)}\n{p.stdout[-2000:]}\n{p.stderr[-3000:]}"]
        cmd, cwd, env, on_stop = list(scaffold.run), str(repo), {**__import__("os").environ}, None
    host = HostServices()
    proc = SolutionProcess(cmd, cwd, env, host.handle, SELFTEST.signatures(), timeout=120, on_stop=on_stop).start()
    try:
        def expect(cond, msg):
            if not cond:
                problems.append(msg)
        r = proc.call("__ping", [b"a", b"", b"\xff\x00"])
        expect(r.ok and r.values == [[b"a", b"", b"\xff\x00"]], f"__ping: {r}")
        r = proc.call("echo_all", b"\x00\x01\xff binary", "h\u00e9llo w\u00f6rld \U0001F510", 42, True)
        expect(r.ok and r.values == [b"\x00\x01\xff binary", "h\u00e9llo w\u00f6rld \U0001F510:42:T"], f"echo: {r}")
        r = proc.call("echo_all", b"", "", -7, False)
        expect(r.ok and r.values == [b"", ":-7:F"], f"echo empty: {r}")
        r = proc.call("echo_all", b"x", "big", 1_767_000_000_123, False)
        expect(r.ok and r.values == [b"x", "big:1767000000123:F"], f"echo int64: {r}")
        r = proc.call("split", "a,b,,c")
        expect(r.ok and r.values == [["a", "b", "", "c"]], f"split: {r}")
        r = proc.call("split", "")
        expect(r.ok and r.values == [[]], f"split empty: {r}")
        r = proc.call("remember", "k:1", b"value \x00\xff")
        expect(r.ok and r.values == [b"value \x00\xff"] and host.store.get("k:1") == b"value \x00\xff", f"remember: {r}")
        r = proc.call("fail_op")
        expect(not r.ok and r.err_code == "fail" and "boom" in (r.err_msg or ""), f"fail_op: {r}")
    except Exception as e:
        problems.append(f"{type(e).__name__}: {e}\nstderr: {proc.stderr[-2000:]}")
    finally:
        proc.stop()
        if keep is None:
            shutil.rmtree(repo, ignore_errors=True)
    return problems


def check_stub(lang: str, opts: dict | None = None) -> list[str]:
    """The unmodified stub must build and answer with 'notimpl'."""
    scaffold = generator(lang)(SELFTEST, opts or {})
    repo = Path(tempfile.mkdtemp(prefix=f"csb-stub-{lang}-"))
    try:
        for rel, content in scaffold.files.items():
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / rel).write_text(content)
        for cmd in scaffold.build:
            p = subprocess.run(cmd, cwd=repo, capture_output=True, text=True, timeout=900)
            if p.returncode != 0:
                return [f"stub build failed: {p.stderr[-2000:]}"]
        proc = SolutionProcess(list(scaffold.run), str(repo), {**__import__("os").environ}, HostServices().handle,
                               SELFTEST.signatures(), timeout=60).start()
        try:
            r = proc.call("echo_all", b"x", "y", 1, True)
            return [] if (not r.ok and r.err_code == "notimpl") else [f"stub did not report notimpl: {r}"]
        finally:
            proc.stop()
    finally:
        shutil.rmtree(repo, ignore_errors=True)
