#!/usr/bin/env python3
"""Secret-safe live acceptance for provisioned Yellowstone tariff rules.

Run this on a trusted proxy host. The client token is read from the managed
0600 TOML rule and is passed to grpcurl only through a child-process
environment. The token and raw rule body are never printed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import tomllib
from dataclasses import dataclass
from typing import Any, Iterable


SYSTEM_PROGRAM = "11111111111111111111111111111111"
TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
COMPUTE_BUDGET_PROGRAM = "ComputeBudget111111111111111111111111111111"
FORBIDDEN_INCLUDE = (SYSTEM_PROGRAM, ATA_PROGRAM, COMPUTE_BUDGET_PROGRAM)
FORBIDDEN_OWNER = (SYSTEM_PROGRAM, TOKEN_PROGRAM, ATA_PROGRAM, COMPUTE_BUDGET_PROGRAM)
BASE58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


@dataclass
class LiveStream:
    label: str
    process: subprocess.Popen[str]


class AcceptanceRunner:
    def __init__(
        self,
        *,
        endpoint: str,
        proto_dir: Path,
        token: str,
        settle_seconds: float,
        reject_seconds: float,
        release_seconds: float,
    ) -> None:
        self.endpoint = endpoint
        self.proto_dir = proto_dir
        self.token = token
        self.settle_seconds = settle_seconds
        self.reject_seconds = reject_seconds
        self.release_seconds = release_seconds
        self.live: list[LiveStream] = []
        self.passed = 0
        self.failed = 0

    def _environment(self) -> dict[str, str]:
        env = os.environ.copy()
        env.update(
            {
                "GRPC_PROXY_TEST_TOKEN": self.token,
                "GRPC_PROXY_TEST_ENDPOINT": self.endpoint,
                "GRPC_PROXY_TEST_PROTO_DIR": str(self.proto_dir),
                "LC_ALL": "C",
            }
        )
        return env

    def _spawn(self, label: str, payload: dict[str, Any]) -> LiveStream:
        # Keep the command itself secret-free. The trusted child shell expands
        # the token from its private environment immediately before grpcurl.
        command = (
            'exec grpcurl -plaintext -max-time 60 '
            '-max-msg-sz 67108864 '
            '-H "x-token: $GRPC_PROXY_TEST_TOKEN" '
            '-import-path "$GRPC_PROXY_TEST_PROTO_DIR" -proto geyser.proto '
            '-d @ "$GRPC_PROXY_TEST_ENDPOINT" geyser.Geyser/Subscribe'
        )
        process = subprocess.Popen(
            ["/bin/sh", "-c", command],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            env=self._environment(),
        )
        assert process.stdin is not None
        process.stdin.write(json.dumps(payload, separators=(",", ":")))
        process.stdin.close()
        process.stdin = None
        stream = LiveStream(label=label, process=process)
        self.live.append(stream)
        return stream

    def _safe_stderr(self, stream: LiveStream) -> str:
        stderr = ""
        if stream.process.stderr is not None:
            stderr = stream.process.stderr.read()
        stderr = stderr.replace(self.token, "[REDACTED]")
        stderr = re.sub(r"sk_[A-Za-z0-9_-]{12,}", "[REDACTED]", stderr)
        return " ".join(stderr.strip().split())[:500]

    def _finish(self, stream: LiveStream) -> None:
        if stream.process.poll() is None:
            stream.process.terminate()
            try:
                stream.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                stream.process.kill()
                stream.process.wait(timeout=3)
        if stream in self.live:
            self.live.remove(stream)

    def close(self, stream: LiveStream, *, wait_for_release: bool = False) -> None:
        self._finish(stream)
        if wait_for_release:
            time.sleep(self.release_seconds)

    def cleanup(self) -> None:
        for stream in list(self.live):
            self._finish(stream)

    def _pass(self, label: str) -> None:
        self.passed += 1
        print(f"PASS {label}", flush=True)

    def _fail(self, label: str, detail: str) -> None:
        self.failed += 1
        print(f"FAIL {label}: {detail}", flush=True)

    def expect_accept(
        self,
        label: str,
        payload: dict[str, Any],
        *,
        keep: bool = False,
        settle_seconds: float | None = None,
    ) -> LiveStream | None:
        stream = self._spawn(label, payload)
        time.sleep(self.settle_seconds if settle_seconds is None else settle_seconds)
        return_code = stream.process.poll()
        if return_code is not None:
            detail = self._safe_stderr(stream) or f"grpcurl exited rc={return_code}"
            self._finish(stream)
            self._fail(label, detail)
            return None
        self._pass(label)
        if keep:
            return stream
        self.close(stream)
        return None

    def expect_reject(
        self,
        label: str,
        payload: dict[str, Any],
        *,
        code: str,
        reason: str,
    ) -> None:
        stream = self._spawn(label, payload)
        deadline = time.monotonic() + self.reject_seconds
        while time.monotonic() < deadline and stream.process.poll() is None:
            time.sleep(0.05)
        if stream.process.poll() is None:
            self._finish(stream)
            self._fail(label, "request remained active instead of being rejected")
            return
        detail = self._safe_stderr(stream)
        self._finish(stream)
        if code.lower() not in detail.lower():
            self._fail(label, f"expected {code}; got {detail or 'empty error'}")
            return
        if reason.lower() not in detail.lower():
            self._fail(label, f"expected reason '{reason}'; got {detail}")
            return
        self._pass(label)


def base58_encode(raw: bytes) -> str:
    number = int.from_bytes(raw, "big")
    encoded = bytearray()
    while number:
        number, remainder = divmod(number, 58)
        encoded.append(BASE58_ALPHABET[remainder])
    leading_zeroes = len(raw) - len(raw.lstrip(b"\x00"))
    return (BASE58_ALPHABET[:1] * leading_zeroes + encoded[::-1]).decode()


def make_pubkeys(count: int, *, namespace: str) -> list[str]:
    return [
        base58_encode(hashlib.sha256(f"{namespace}:{index}".encode()).digest())
        for index in range(count)
    ]


def accounts_request(*, accounts: Iterable[str] = (), owners: Iterable[str] = ()) -> dict[str, Any]:
    return {
        "accounts": {
            "acceptance": {
                "account": list(accounts),
                "owner": list(owners),
            }
        }
    }


def transaction_request(program: str) -> dict[str, Any]:
    return {"transactions": {"acceptance": {"account_include": [program]}}}


def transaction_status_request(program: str) -> dict[str, Any]:
    return {"transactions_status": {"acceptance": {"account_include": [program]}}}


def block_request(
    accounts: Iterable[str] = (),
    **flags: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {"account_include": list(accounts)}
    payload.update(flags)
    return {"blocks": {"acceptance": payload}}


def require_stream(stream: LiveStream | None, runner: AcceptanceRunner, label: str) -> LiveStream:
    if stream is None:
        runner.cleanup()
        raise RuntimeError(f"cannot continue aggregate test after failed prerequisite: {label}")
    return stream


def run_policy_matrix(runner: AcceptanceRunner, *, full_blocks: bool, sample: str) -> None:
    runner.expect_accept(
        "axis/accounts.account allows Token",
        accounts_request(accounts=[TOKEN_PROGRAM]),
    )
    for program in FORBIDDEN_OWNER:
        runner.expect_reject(
            f"axis/accounts.owner rejects {program[:10]}",
            accounts_request(owners=[program]),
            code="InvalidArgument",
            reason="is not allowed",
        )

    for label, request_factory in (
        ("transactions", transaction_request),
        ("transactions_status", transaction_status_request),
        ("blocks", lambda program: block_request([program])),
    ):
        runner.expect_accept(f"axis/{label} allows Token", request_factory(TOKEN_PROGRAM))
        for program in FORBIDDEN_INCLUDE:
            runner.expect_reject(
                f"axis/{label} rejects {program[:10]}",
                request_factory(program),
                code="InvalidArgument",
                reason="is not allowed",
            )

    runner.expect_reject(
        "transactions vote=false firehose",
        {"transactions": {"acceptance": {"vote": False}}},
        code="InvalidArgument",
        reason="subscription with empty filter",
    )
    runner.expect_accept("blocks filtered", block_request([sample]))

    unfiltered = (
        ("plain", block_request()),
        ("transactions", block_request(include_transactions=True)),
        ("accounts", block_request(include_accounts=True)),
        ("entries", block_request(include_entries=True)),
    )
    for variant, payload in unfiltered:
        if full_blocks:
            runner.expect_accept(f"blocks unfiltered/{variant}", payload)
        else:
            runner.expect_reject(
                f"blocks unfiltered/{variant}",
                payload,
                code="InvalidArgument",
                reason="empty account_include",
            )


def run_aggregate_matrix(
    runner: AcceptanceRunner,
    *,
    connections: int,
    addresses: int,
    owners: int,
    upstream_addresses_per_stream: int,
    pubkeys: list[str],
) -> None:
    split = min(500, addresses)
    first_total = min(1_000, addresses)
    first_payload = {
        "accounts": {
            "part-a": {"account": pubkeys[:split]},
            "part-b": {"account": pubkeys[split:first_total]},
        }
    }
    first = require_stream(
        runner.expect_accept(
            f"addresses first stream/two filters={first_total}",
            first_payload,
            keep=True,
        ),
        runner,
        "addresses first stream",
    )
    address_streams = [first]
    cursor = first_total
    while cursor < addresses:
        end = min(cursor + upstream_addresses_per_stream, addresses)
        address_streams.append(
            require_stream(
                runner.expect_accept(
                    f"addresses aggregate chunk={cursor + 1}..{end}",
                    accounts_request(accounts=pubkeys[cursor:end]),
                    keep=True,
                ),
                runner,
                f"addresses aggregate chunk ending at {end}",
            )
        )
        cursor = end
    runner._pass(f"addresses aggregate exact={addresses}")
    runner.expect_reject(
        f"addresses aggregate rejects={addresses + 1}",
        accounts_request(accounts=[pubkeys[addresses]]),
        code="ResourceExhausted",
        reason=f"({addresses + 1} > {addresses})",
    )
    runner.close(first, wait_for_release=True)
    address_streams.remove(first)
    replacement = require_stream(
        runner.expect_accept(
            "addresses counter release",
            accounts_request(accounts=[pubkeys[addresses]]),
            keep=True,
        ),
        runner,
        "addresses counter release",
    )
    for stream in address_streams:
        runner.close(stream)
    runner.close(replacement, wait_for_release=True)

    overflow_filters: dict[str, Any] = {}
    cursor = 0
    while cursor < addresses + 1:
        end = min(cursor + upstream_addresses_per_stream, addresses + 1)
        overflow_filters[f"part-{len(overflow_filters) + 1}"] = {
            "account": pubkeys[cursor:end]
        }
        cursor = end
    one_request_overflow = {"accounts": overflow_filters}
    runner.expect_reject(
        f"addresses one request rejects={addresses + 1}",
        one_request_overflow,
        code="InvalidArgument",
        reason=f"({addresses + 1} > {addresses})",
    )

    if owners > 0:
        first_owners = max(1, owners // 2)
        owner_a = require_stream(
            runner.expect_accept(
                f"owners first stream={first_owners}",
                accounts_request(owners=pubkeys[:first_owners]),
                keep=True,
            ),
            runner,
            "owners first stream",
        )
        owner_b = require_stream(
            runner.expect_accept(
                f"owners aggregate exact={owners}",
                accounts_request(owners=pubkeys[first_owners:owners]),
                keep=True,
            ),
            runner,
            "owners exact limit",
        )
        runner.expect_reject(
            f"owners aggregate rejects={owners + 1}",
            accounts_request(owners=[pubkeys[owners]]),
            code="ResourceExhausted",
            reason=f"({owners + 1} > {owners})",
        )
        runner.close(owner_a)
        runner.close(owner_b, wait_for_release=True)

    connection_streams: list[LiveStream] = []
    for index in range(connections):
        connection_streams.append(
            require_stream(
                runner.expect_accept(
                    f"connections accepted {index + 1}/{connections}",
                    {"slots": {f"stream-{index}": {}}},
                    keep=True,
                    settle_seconds=0.35,
                ),
                runner,
                f"connection {index + 1}",
            )
        )
    runner.expect_reject(
        f"connections reject={connections + 1}",
        {"slots": {"overflow": {}}},
        code="ResourceExhausted",
        reason="too many simultaneous connections",
    )
    runner.close(connection_streams.pop(0), wait_for_release=True)
    replacement_connection = require_stream(
        runner.expect_accept(
            "connections counter release",
            {"slots": {"replacement": {}}},
            keep=True,
        ),
        runner,
        "connections counter release",
    )
    for stream in connection_streams:
        runner.close(stream)
    runner.close(replacement_connection, wait_for_release=True)


def load_rule(path: Path) -> tuple[str, dict[str, Any]]:
    mode = path.stat().st_mode & 0o777
    if mode & 0o077:
        raise RuntimeError(f"rule permissions are too broad: {oct(mode)}")
    data = tomllib.loads(path.read_text())
    tokens = data.get("tokens")
    if not isinstance(tokens, list) or len(tokens) != 1 or not isinstance(tokens[0], str):
        raise RuntimeError("expected exactly one managed client token")
    if data.get("access_mode") != "token_only":
        raise RuntimeError("acceptance requires access_mode=token_only")
    return tokens[0], data


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rule-file", required=True, type=Path)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--proto-dir", required=True, type=Path)
    parser.add_argument("--connections", required=True, type=int)
    parser.add_argument("--addresses", required=True, type=int)
    parser.add_argument("--owners", required=True, type=int)
    parser.add_argument("--upstream-addresses-per-stream", type=int, default=2000)
    parser.add_argument("--full-blocks", choices=("allow", "deny"), required=True)
    parser.add_argument("--settle-seconds", type=float, default=1.0)
    parser.add_argument("--reject-seconds", type=float, default=2.5)
    parser.add_argument("--release-seconds", type=float, default=1.5)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    token, rule = load_rule(args.rule_file)
    expected = {
        "max_connections": args.connections,
        "addresses": args.addresses,
        "owners": args.owners,
    }
    rendered = {
        "max_connections": rule.get("max_connections"),
        "addresses": rule.get("accounts", {}).get("account_max"),
        "owners": rule.get("accounts", {}).get("owner_max"),
    }
    if rendered != expected:
        print(f"FAIL preflight: rendered limits {rendered} != expected {expected}")
        return 2
    if not args.proto_dir.joinpath("geyser.proto").is_file():
        print("FAIL preflight: geyser.proto not found")
        return 2
    if not args.endpoint or any(char.isspace() for char in args.endpoint):
        print("FAIL preflight: invalid endpoint")
        return 2

    print(
        "TARGET "
        f"client_id={rule.get('client_id')} endpoint={args.endpoint} "
        f"connections={args.connections} addresses={args.addresses} owners={args.owners} "
        f"full_blocks={args.full_blocks} token=[REDACTED]",
        flush=True,
    )
    pubkeys = make_pubkeys(max(args.addresses + 1, args.owners + 1, 8), namespace=str(rule.get("client_id")))
    runner = AcceptanceRunner(
        endpoint=args.endpoint,
        proto_dir=args.proto_dir,
        token=token,
        settle_seconds=args.settle_seconds,
        reject_seconds=args.reject_seconds,
        release_seconds=args.release_seconds,
    )
    try:
        run_policy_matrix(
            runner,
            full_blocks=args.full_blocks == "allow",
            sample=pubkeys[0],
        )
        run_aggregate_matrix(
            runner,
            connections=args.connections,
            addresses=args.addresses,
            owners=args.owners,
            upstream_addresses_per_stream=args.upstream_addresses_per_stream,
            pubkeys=pubkeys,
        )
    except Exception as exc:  # noqa: BLE001 - sanitize before reporting
        safe = str(exc).replace(token, "[REDACTED]")
        safe = re.sub(r"sk_[A-Za-z0-9_-]{12,}", "[REDACTED]", safe)
        runner.failed += 1
        print(f"FAIL runner: {safe}", flush=True)
    finally:
        runner.cleanup()
        token = "[REDACTED]"

    print(f"SUMMARY pass={runner.passed} fail={runner.failed}", flush=True)
    return 0 if runner.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
