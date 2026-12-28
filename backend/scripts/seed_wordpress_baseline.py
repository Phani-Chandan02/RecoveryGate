"""Idempotent WordPress baseline initialization, post seeding, and PNG media upload.

Used during live cluster setup and experimental baseline resets.
Never hardcodes credentials; password comes from --admin-password or
RECOVERYGATE_WORDPRESS_TEST_PASSWORD.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import os
import re

import httpx

# Minimal valid 1x1 transparent PNG (67 bytes)
MINIMAL_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk"
    "+A8AAQUBAScY42YAAAAASUVORK5CYII="
)

NONCE_PATTERNS = (
    re.compile(r'createNonceMiddleware\(\s*"([a-f0-9]+)"\s*\)'),
    re.compile(r"createNonceMiddleware\(\s*'([a-f0-9]+)'\s*\)"),
    re.compile(r'"nonce"\s*:\s*"([a-f0-9]+)"'),
    re.compile(r'wpApiSettings\s*=\s*\{[^}]*"nonce"\s*:\s*"([a-f0-9]+)"'),
)


def _extract_rest_nonce(html: str) -> str | None:
    for pattern in NONCE_PATTERNS:
        match = pattern.search(html)
        if match:
            return match.group(1)
    return None


def seed_wordpress_baseline(
    *,
    base_url: str,
    admin_user: str,
    admin_password: str,
    admin_email: str,
) -> None:
    """Complete WordPress install, verify admin login, and ensure baseline post + media."""
    root = base_url.rstrip("/")
    with httpx.Client(base_url=root, timeout=30.0) as client:
        # 1. Complete five-minute web installation if uninitialized
        probe = client.get("/", follow_redirects=True)
        if "install.php" in str(probe.url) or "setup-config.php" in str(probe.url):
            resp = client.post(
                "/wp-admin/install.php?step=2",
                data={
                    "weblog_title": "RecoveryGate CMS",
                    "user_name": admin_user,
                    "admin_password": admin_password,
                    "admin_password2": admin_password,
                    "pw_weak": "1",
                    "admin_email": admin_email,
                    "blog_public": "0",
                    "Submit": "Install WordPress",
                },
                follow_redirects=True,
            )
            if resp.status_code != 200 or "WordPress has been installed" not in resp.text:
                if "Already Installed" not in resp.text:
                    raise RuntimeError(
                        f"WordPress install failed (HTTP {resp.status_code})"
                    )
            print("[OK] Completed WordPress initial installation.")
        else:
            print("[SKIP] WordPress already installed.")

        # 2. Authenticate admin session
        client.cookies.set("wordpress_test_cookie", "WP%20Cookie%20check")
        login_resp = client.post(
            "/wp-login.php",
            data={
                "log": admin_user,
                "pwd": admin_password,
                "wp-submit": "Log In",
                "redirect_to": "/wp-admin/",
                "testcookie": "1",
            },
            follow_redirects=False,
        )
        has_cookie = any(name.startswith("wordpress_logged_in") for name in client.cookies.keys())
        if not has_cookie and "wp-admin" not in str(login_resp.headers.get("location", "")):
            raise RuntimeError(
                f"WordPress admin login failed (HTTP {login_resp.status_code})."
            )
        print("[OK] Authenticated WordPress admin session.")

        # 3. Acquire REST API nonce from /wp-admin/post-new.php
        editor_resp = client.get("/wp-admin/post-new.php", follow_redirects=True)
        rest_nonce = _extract_rest_nonce(editor_resp.text)
        if not rest_nonce:
            # Fallback to index / edit.php
            edit_resp = client.get("/wp-admin/edit.php", follow_redirects=True)
            rest_nonce = _extract_rest_nonce(edit_resp.text)
        if not rest_nonce:
            raise RuntimeError("Could not extract WordPress REST API nonce from /wp-admin/.")

        headers = {"X-WP-Nonce": rest_nonce}

        # 4. Seed baseline post idempotently (via ?rest_route to work before/after permalinks)
        posts_resp = client.get("/?rest_route=/wp/v2/posts")
        posts_resp.raise_for_status()
        posts = posts_resp.json()
        titles = [
            str((p.get("title") or {}).get("rendered") or "")
            for p in posts
            if isinstance(p, dict)
        ]
        if "RecoveryGate Baseline Post" not in titles:
            create_post = client.post(
                "/?rest_route=/wp/v2/posts",
                headers=headers,
                json={
                    "title": "RecoveryGate Baseline Post",
                    "content": "Deterministic baseline post for RecoveryGate recovery validation.",
                    "status": "publish",
                },
            )
            create_post.raise_for_status()
            print(f"[CREATED] Baseline post id={create_post.json().get('id')}")
        else:
            print("[SKIP] Baseline post already exists.")

        # 5. Seed baseline PNG media upload idempotently
        media_resp = client.get("/?rest_route=/wp/v2/media")
        media_resp.raise_for_status()
        media_items = media_resp.json()
        if not media_items:
            png_bytes = base64.b64decode(MINIMAL_PNG_B64)
            upload_resp = client.post(
                "/?rest_route=/wp/v2/media",
                headers={
                    **headers,
                    "Content-Type": "image/png",
                    "Content-Disposition": 'attachment; filename="recoverygate-baseline.png"',
                },
                content=png_bytes,
            )
            upload_resp.raise_for_status()
            print(
                "[CREATED] Baseline PNG media id="
                f"{upload_resp.json().get('id')} url={upload_resp.json().get('source_url')}"
            )
        else:
            print(f"[SKIP] {len(media_items)} media item(s) already present.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed WordPress baseline posts and media")
    parser.add_argument("--base-url", default="http://127.0.0.1:8088")
    parser.add_argument("--admin-user", default="wpadmin")
    parser.add_argument(
        "--admin-password",
        default=os.environ.get("RECOVERYGATE_WORDPRESS_TEST_PASSWORD"),
    )
    parser.add_argument("--admin-email", default="wpadmin@recoverygate.local")
    args = parser.parse_args()
    password: str = args.admin_password or getpass.getpass("WordPress admin password: ")
    if not password:
        raise SystemExit("WordPress admin password cannot be empty.")
    seed_wordpress_baseline(
        base_url=args.base_url,
        admin_user=args.admin_user,
        admin_password=password,
        admin_email=args.admin_email,
    )


if __name__ == "__main__":
    main()
