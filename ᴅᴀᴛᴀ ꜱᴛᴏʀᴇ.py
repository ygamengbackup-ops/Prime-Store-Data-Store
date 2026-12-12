import asyncio
import base64
import gzip
import hashlib
import hmac
import io
import json
import logging
import os
import sqlite3
import subprocess
import sys
import time
import zipfile
from datetime import datetime, timedelta, timezone

REQUIRED_PACKAGES = ["aiogram>=3.34.0"]


def ensure_dependencies():
    try:
        import aiogram  # noqa: F401
    except ImportError:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--quiet", *REQUIRED_PACKAGES])


ensure_dependencies()

from aiogram import Bot, Dispatcher, F
from aiogram.client.default import DefaultBotProperties
from aiogram.filters import Command
from aiogram.types import (
    Message,
    CallbackQuery,
    InlineKeyboardMarkup,
    InlineKeyboardButton,
    ReplyKeyboardMarkup,
    KeyboardButton,
    BufferedInputFile,
)

# ==========================================
# CONFIGURATION (VAULT / DATA STORAGE BOT)
# ==========================================
VAULT_BOT_TOKEN = os.getenv("VAULT_BOT_TOKEN", "9044444361:AAHbpA1-ctWSJWQ-PepkNNGrq3jy5S8GXNk").strip()
MAIN_BOT_TOKEN = os.getenv("BOT_TOKEN", "9124957582:AAG1yBP6WzNGCx6aIhB9aanQ0q0cmVM0v3M").strip()
OWNER_ID = int(os.getenv("ADMIN_ID", "7940269685"))
EXTRA_ADMIN_IDS_RAW = os.getenv("EXTRA_ADMIN_IDS", "7940269685")
DATA_DIR = os.getenv("VAULT_DATA_DIR", os.getenv("DATA_DIR", "."))
os.makedirs(DATA_DIR, exist_ok=True)

VAULT_DB_FILE = os.path.join(DATA_DIR, "vault_storage.db")
MAIN_DB_FILE = os.path.join(DATA_DIR, "prime_store.db")
LATEST_SNAPSHOT_FILE = os.path.join(DATA_DIR, "vault_latest_snapshot.psvault")
VAULT_SYNC_SECRET = os.getenv(
    "VAULT_SYNC_SECRET",
    hashlib.sha256(f"{MAIN_BOT_TOKEN}:{OWNER_ID}:PRIME_VAULT_V1".encode("utf-8")).hexdigest(),
)

IST = timezone(timedelta(hours=5, minutes=30))


def now_ist() -> datetime:
    return datetime.now(IST)


logging.basicConfig(level=logging.INFO)

if not VAULT_BOT_TOKEN:
    raise RuntimeError(
        "VAULT_BOT_TOKEN is missing! Set environment variable VAULT_BOT_TOKEN with your Vault Bot token from @BotFather."
    )

vault_bot = Bot(token=VAULT_BOT_TOKEN, default=DefaultBotProperties(parse_mode="HTML"))
dp = Dispatcher()


def is_authorized_admin(user_id: int) -> bool:
    if int(user_id) == int(OWNER_ID):
        return True
    for part in EXTRA_ADMIN_IDS_RAW.split(","):
        p = part.strip()
        if p.isdigit() and int(p) == int(user_id):
            return True
    if os.path.exists(MAIN_DB_FILE):
        try:
            conn = sqlite3.connect(MAIN_DB_FILE)
            row = conn.execute("SELECT user_id FROM extra_admins WHERE user_id=?", (int(user_id),)).fetchone()
            conn.close()
            if row:
                return True
        except Exception:
            pass
    return False


def init_vault_db():
    conn = sqlite3.connect(VAULT_DB_FILE)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS snapshots (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        snapshot_id TEXT UNIQUE,
        created_at_ist TEXT,
        stored_at_ist TEXT,
        users_count INTEGER DEFAULT 0,
        orders_count INTEGER DEFAULT 0,
        products_count INTEGER DEFAULT 0,
        keys_count INTEGER DEFAULT 0,
        total_balance_inr REAL DEFAULT 0.0,
        payload_b64 TEXT,
        raw_bundle_json TEXT
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS pending_transfers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        snapshot_id TEXT,
        requested_by INTEGER,
        status TEXT DEFAULT 'pending',
        created_at TEXT
    )""")
    conn.commit()
    conn.close()


def _compute_hmac(payload_bytes: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()


def parse_snapshot_bytes(raw_bytes: bytes) -> tuple[bool, dict | None, str]:
    try:
        obj = json.loads(raw_bytes.decode("utf-8"))
    except Exception as e:
        return False, None, f"JSON decode error: {e}"

    if isinstance(obj, dict) and obj.get("magic") == "PSVAULT1" and "gz_b64" in obj:
        try:
            gz_bytes = base64.b64decode(obj["gz_b64"].encode("ascii"))
        except Exception as e:
            return False, None, f"Base64 decode error: {e}"

        if obj.get("sha256_gz") and obj["sha256_gz"] != hashlib.sha256(gz_bytes).hexdigest():
            return False, None, "SHA-256 mismatch"

        if obj.get("hmac_sha256") and VAULT_SYNC_SECRET:
            expected = _compute_hmac(gz_bytes, VAULT_SYNC_SECRET)
            if not hmac.compare_digest(obj["hmac_sha256"], expected):
                return False, None, "HMAC signature mismatch"

        try:
            bundle = json.loads(gzip.decompress(gz_bytes).decode("utf-8"))
            if isinstance(bundle, dict) and "tables" in bundle:
                return True, bundle, "OK"
        except Exception as e:
            return False, None, f"Decompress error: {e}"

    if isinstance(obj, dict) and "tables" in obj:
        return True, obj, "OK"

    return False, None, "Invalid snapshot structure"


def build_snapshot_from_local_main_db() -> tuple[bool, bytes, dict, str]:
    """
    If prime_store.db is present on disk, creates a fresh full snapshot from it.
    """
    if not os.path.exists(MAIN_DB_FILE):
        return False, b"", {}, "prime_store.db not found on disk"

    all_tables = [
        "users",
        "extra_admins",
        "categories",
        "products",
        "variants",
        "product_keys",
        "product_notify_subscribers",
        "orders",
        "deposits",
        "settings",
        "vault_sync_log",
    ]
    conn = sqlite3.connect(MAIN_DB_FILE)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    existing_tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}

    tables_dump = {}
    counts = {}
    for tbl in all_tables:
        if tbl not in existing_tables:
            continue
        cols = [r["name"] for r in c.execute(f"PRAGMA table_info({tbl})").fetchall()]
        rows = [dict(r) for r in c.execute(f"SELECT * FROM {tbl}").fetchall()]
        tables_dump[tbl] = {"columns": cols, "rows": rows}
        counts[tbl] = len(rows)
    conn.close()

    snap_id = f"SNAP-{now_ist().strftime('%Y%m%d-%H%M%S')}-{int(time.time()) % 10000}"
    bundle = {
        "format": "PRIME_STORE_FULL_SNAPSHOT_V1",
        "snapshot_id": snap_id,
        "created_at_ist": now_ist().strftime("%Y-%m-%d %H:%M:%S"),
        "owner_id": OWNER_ID,
        "counts": counts,
        "tables": tables_dump,
    }
    raw_json = json.dumps(bundle, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    gz_bytes = gzip.compress(raw_json, compresslevel=9)
    header = {
        "magic": "PSVAULT1",
        "snapshot_id": snap_id,
        "created_at_ist": bundle["created_at_ist"],
        "counts": counts,
        "sha256_gz": hashlib.sha256(gz_bytes).hexdigest(),
        "hmac_sha256": _compute_hmac(gz_bytes, VAULT_SYNC_SECRET),
        "gz_b64": base64.b64encode(gz_bytes).decode("ascii"),
    }
    pkg_bytes = json.dumps(header, ensure_ascii=False).encode("utf-8")
    return True, pkg_bytes, bundle, snap_id


def save_snapshot_to_vault_db(raw_bytes: bytes, bundle: dict) -> str:
    init_vault_db()
    snap_id = bundle.get("snapshot_id") or f"SNAP-{now_ist().strftime('%Y%m%d-%H%M%S')}"
    created_at = bundle.get("created_at_ist") or now_ist().strftime("%Y-%m-%d %H:%M:%S")
    stored_at = now_ist().strftime("%Y-%m-%d %H:%M:%S")

    tables = bundle.get("tables") or {}
    users_rows = (tables.get("users") or {}).get("rows") or []
    orders_rows = (tables.get("orders") or {}).get("rows") or []
    products_rows = (tables.get("products") or {}).get("rows") or []
    keys_rows = (tables.get("product_keys") or {}).get("rows") or []

    unused_keys = sum(1 for kr in keys_rows if int(kr.get("is_used") or 0) == 0)
    tot_bal = sum(float(ur.get("balance") or 0.0) + float(ur.get("bonus_balance") or 0.0) for ur in users_rows)

    conn = sqlite3.connect(VAULT_DB_FILE)
    c = conn.cursor()
    c.execute(
        """INSERT OR REPLACE INTO snapshots
           (snapshot_id, created_at_ist, stored_at_ist, users_count, orders_count, products_count, keys_count, total_balance_inr, payload_b64, raw_bundle_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            snap_id,
            created_at,
            stored_at,
            len(users_rows),
            len(orders_rows),
            len(products_rows),
            unused_keys,
            float(tot_bal),
            base64.b64encode(raw_bytes).decode("ascii"),
            json.dumps(bundle, ensure_ascii=False),
        ),
    )
    conn.commit()
    conn.close()

    with open(LATEST_SNAPSHOT_FILE, "wb") as lf:
        lf.write(raw_bytes)

    return snap_id


def get_latest_vault_snapshot() -> tuple[bytes | None, dict | None]:
    init_vault_db()
    conn = sqlite3.connect(VAULT_DB_FILE)
    row = conn.execute(
        "SELECT payload_b64, raw_bundle_json FROM snapshots ORDER BY id DESC LIMIT 1"
    ).fetchone()
    conn.close()

    if row and row[0]:
        raw_b = base64.b64decode(row[0].encode("ascii"))
        bundle = json.loads(row[1]) if row[1] else None
        return raw_b, bundle

    if os.path.exists(LATEST_SNAPSHOT_FILE):
        with open(LATEST_SNAPSHOT_FILE, "rb") as lf:
            raw_b = lf.read()
        ok, bundle, _ = parse_snapshot_bytes(raw_b)
        if ok:
            return raw_b, bundle

    return None, None


def apply_bundle_to_main_db_if_present(bundle: dict) -> tuple[bool, str]:
    """
    Applies the stored snapshot directly into prime_store.db if prime_store.db exists
    in the shared/current working directory, preserving every user's exact balance,
    spin balance, reseller status, orders, products, and keys.
    """
    if not os.path.exists(MAIN_DB_FILE):
        return False, "prime_store.db not found in local directory (will restore on Main Bot boot via Vault API)."

    tables_data = bundle.get("tables") or {}
    all_tables = [
        "users",
        "extra_admins",
        "categories",
        "products",
        "variants",
        "product_keys",
        "product_notify_subscribers",
        "orders",
        "deposits",
        "settings",
        "vault_sync_log",
    ]
    preserved_keys = {"vault_bot_token", "vault_chat_id", "vault_sync_secret"}
    conn = sqlite3.connect(MAIN_DB_FILE)
    c = conn.cursor()

    saved_creds = {}
    try:
        for k in preserved_keys:
            r = c.execute("SELECT value FROM settings WHERE key=?", (k,)).fetchone()
            if r:
                saved_creds[k] = r[0]
    except Exception:
        pass

    restored_counts = {}
    try:
        c.execute("BEGIN TRANSACTION")
        for tbl in all_tables:
            if tbl not in tables_data:
                continue
            existing_cols = [r[1] for r in c.execute(f"PRAGMA table_info({tbl})").fetchall()]
            if not existing_cols:
                continue
            rows = (tables_data[tbl] or {}).get("rows") or []
            c.execute(f"DELETE FROM {tbl}")
            if rows:
                cols = [col for col in (tables_data[tbl].get("columns") or list(rows[0].keys())) if col in existing_cols]
                if not cols:
                    cols = [col for col in rows[0].keys() if col in existing_cols]
                placeholders = ",".join(["?"] * len(cols))
                sql = f"INSERT INTO {tbl} ({','.join(cols)}) VALUES ({placeholders})"
                c.executemany(sql, [tuple(row.get(col) for col in cols) for row in rows])
            restored_counts[tbl] = len(rows)

        for k, v in saved_creds.items():
            c.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (k, v))
        c.execute("UPDATE users SET bonus_expiry = 0 WHERE bonus_balance > 0 AND bonus_expiry != 0")
        c.execute("UPDATE settings SET value='OFF' WHERE key='auto_delete_chat'")
        conn.commit()
    except Exception as e:
        conn.rollback()
        conn.close()
        return False, f"Failed applying to prime_store.db: {e}"

    conn.close()
    return True, (
        f"Users: {restored_counts.get('users', 0)} | "
        f"Orders: {restored_counts.get('orders', 0)} | "
        f"Products: {restored_counts.get('products', 0)} | "
        f"Keys: {restored_counts.get('product_keys', 0)}"
    )


def build_data_export_zip(raw_snapshot_bytes: bytes, bundle: dict) -> bytes:
    """
    Creates a clean .zip containing the signed snapshot (.psvault) and human-readable JSON/summary
    for admin download.
    """
    buf = io.BytesIO()
    snap_id = bundle.get("snapshot_id") or "SNAPSHOT"
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{snap_id}.psvault", raw_snapshot_bytes)
        zf.writestr(f"{snap_id}_readable.json", json.dumps(bundle, indent=2, ensure_ascii=False).encode("utf-8"))
    return buf.getvalue()


def vault_menu_kb() -> ReplyKeyboardMarkup:
    return ReplyKeyboardMarkup(
        keyboard=[
            [KeyboardButton(text="/restore"), KeyboardButton(text="/sync")],
            [KeyboardButton(text="/download"), KeyboardButton(text="/stats")],
        ],
        resize_keyboard=True,
    )


def vault_inline_kb(snap_id: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="🔄 Transfer / Restore To Main Bot", callback_data=f"vault_do_restore:{snap_id}")],
            [InlineKeyboardButton(text="📥 Download Data Archive (.zip)", callback_data=f"vault_do_download:{snap_id}")],
        ]
    )


# ==========================================
# COMMANDS & HANDLERS (MINIMALIST VAULT BOT)
# ==========================================
@dp.message(Command("start", "menu", "help"))
async def cmd_vault_start(message: Message):
    if not is_authorized_admin(message.from_user.id):
        return await message.answer("🔒 This Vault Bot is restricted to authorized store admins.")

    init_vault_db()
    raw_b, bundle = get_latest_vault_snapshot()
    snap_info = bundle.get("snapshot_id") if bundle else "No snapshot stored yet"

    txt = (
        "🗄️ <b>PRIME STORE — DATA VAULT BOT</b>\n"
        "━━━━━━━━━━━━━━━━━━\n"
        "এই বটে আপনার স্টোরের সমস্ত ডাটা নিরাপদে স্টোর করা হয় এবং প্রয়োজনে মেইন বটে পুনরায় ট্রান্সফার করা যায়:\n\n"
        "• <code>/sync</code> — এখনই স্টোরের সমস্ত ডাটা এই ভল্টে সেভ করুন\n"
        "• <code>/restore</code> — এই ভল্টের ডাটা পুনরায় মেইন বটে ট্রান্সফার করুন (ব্যালেন্স ও ইউজার ডাটা অপরিবর্তিত থাকবে)\n"
        "• <code>/download</code> — সমস্ত ডাটা ব্যাকআপ ডাউনলোড করুন\n"
        "• <code>/stats</code> — স্টোরের বর্তমান ডাটার হিসাব দেখুন\n\n"
        f"📌 <b>Latest Snapshot:</b> <code>{snap_info}</code>"
    )
    await message.answer(txt, reply_markup=vault_menu_kb())


@dp.message(Command("stats"))
async def cmd_vault_stats(message: Message):
    if not is_authorized_admin(message.from_user.id):
        return
    raw_b, bundle = get_latest_vault_snapshot()
    if not bundle:
        ok_l, pkg_b, b_l, _ = build_snapshot_from_local_main_db()
        if ok_l:
            save_snapshot_to_vault_db(pkg_b, b_l)
            bundle = b_l

    if not bundle:
        return await message.answer("⚠️ এখনো কোনো ডাটা স্ন্যাপশট ভল্টে সংরক্ষিত হয়নি।")

    tables = bundle.get("tables") or {}
    u_rows = (tables.get("users") or {}).get("rows") or []
    o_rows = (tables.get("orders") or {}).get("rows") or []
    p_rows = (tables.get("products") or {}).get("rows") or []
    k_rows = (tables.get("product_keys") or {}).get("rows") or []
    unused_keys = sum(1 for r in k_rows if int(r.get("is_used") or 0) == 0)
    tot_bal = sum(float(r.get("balance") or 0.0) + float(r.get("bonus_balance") or 0.0) for r in u_rows)

    txt = (
        "📊 <b>VAULT STORED DATA SUMMARY</b>\n"
        "━━━━━━━━━━━━━━━━━━\n"
        f"🆔 <b>Snapshot ID:</b> <code>{bundle.get('snapshot_id', 'N/A')}</code>\n"
        f"🕒 <b>Saved At (IST):</b> <code>{bundle.get('created_at_ist', 'N/A')}</code>\n"
        f"👥 <b>Total Users:</b> <code>{len(u_rows)}</code>\n"
        f"💰 <b>Total User Balance:</b> <code>₹{tot_bal:.2f}</code>\n"
        f"🧾 <b>Total Orders:</b> <code>{len(o_rows)}</code>\n"
        f"📦 <b>Total Products:</b> <code>{len(p_rows)}</code>\n"
        f"🔑 <b>Available Keys:</b> <code>{unused_keys}</code>"
    )
    await message.answer(txt, reply_markup=vault_inline_kb(bundle.get("snapshot_id", "LATEST")))


@dp.message(Command("sync"))
async def cmd_vault_sync(message: Message):
    if not is_authorized_admin(message.from_user.id):
        return
    ok_l, pkg_b, b_l, snap_id = build_snapshot_from_local_main_db()
    if ok_l:
        save_snapshot_to_vault_db(pkg_b, b_l)
        await message.answer(
            f"✅ <b>Data Synced To Vault!</b>\n🆔 Snapshot: <code>{snap_id}</code>",
            reply_markup=vault_inline_kb(snap_id),
        )
        return

    raw_b, bundle = get_latest_vault_snapshot()
    if bundle:
        await message.answer(
            f"ℹ️ Latest stored snapshot already in Vault: <code>{bundle.get('snapshot_id')}</code>\n"
            "মেইন বট চালু থাকলে অটো-সিংক আপডেট ডাটা পাঠিয়ে দেবে।",
            reply_markup=vault_inline_kb(bundle.get("snapshot_id", "LATEST")),
        )
    else:
        await message.answer("⚠️ Local prime_store.db পাওয়া যায়নি এবং ভল্টেও কোনো স্ন্যাপশট নেই।")


@dp.message(Command("restore", "transfer"))
async def cmd_vault_restore(message: Message):
    if not is_authorized_admin(message.from_user.id):
        return
    raw_b, bundle = get_latest_vault_snapshot()
    if not raw_b or not bundle:
        return await message.answer("❌ ভল্টে রিস্টোর করার মতো কোনো স্ন্যাপশট পাওয়া যায়নি।")

    snap_id = bundle.get("snapshot_id", "LATEST")
    init_vault_db()
    conn = sqlite3.connect(VAULT_DB_FILE)
    conn.execute(
        "INSERT INTO pending_transfers (snapshot_id, requested_by, status, created_at) VALUES (?, ?, 'pending', ?)",
        (snap_id, message.from_user.id, now_ist().strftime("%Y-%m-%d %H:%M:%S")),
    )
    conn.commit()
    conn.close()

    applied_ok, applied_info = apply_bundle_to_main_db_if_present(bundle)
    doc = BufferedInputFile(raw_b, filename=f"{snap_id}.psvault")

    if applied_ok:
        await message.answer_document(
            document=doc,
            caption=(
                f"✅ <b>DATA TRANSFERRED & RESTORED TO MAIN BOT!</b>\n"
                f"🆔 Snapshot: <code>{snap_id}</code>\n"
                f"📊 {applied_info}\n\n"
                "সব ইউজার, ব্যালেন্স, স্পিন, রিসেলার ও অর্ডার ডাটা অপরিবর্তিত রাখা হয়েছে।"
            ),
        )
    else:
        await message.answer_document(
            document=doc,
            caption=(
                f"🔄 <b>RESTORE PACKAGE READY FOR MAIN BOT</b>\n"
                f"🆔 Snapshot: <code>{snap_id}</code>\n"
                f"ℹ️ {applied_info}\n\n"
                "মেইন বট অন করলে এই স্ন্যাপশট থেকে সব ডাটা রিস্টোর হয়ে যাবে (অথবা মেইন বটের Admin Panel → Vault Bot Sync & Restore থেকে এই ফাইলটি আপলোড করতে পারেন)।"
            ),
        )


@dp.message(Command("download", "export"))
async def cmd_vault_download(message: Message):
    if not is_authorized_admin(message.from_user.id):
        return
    raw_b, bundle = get_latest_vault_snapshot()
    if not raw_b or not bundle:
        ok_l, pkg_b, b_l, _ = build_snapshot_from_local_main_db()
        if ok_l:
            save_snapshot_to_vault_db(pkg_b, b_l)
            raw_b, bundle = pkg_b, b_l

    if not raw_b or not bundle:
        return await message.answer("❌ ডাউনলোড করার মতো কোনো স্ন্যাপশট নেই।")

    zip_bytes = build_data_export_zip(raw_b, bundle)
    snap_id = bundle.get("snapshot_id", "SNAPSHOT")
    await message.answer_document(
        document=BufferedInputFile(zip_bytes, filename=f"{snap_id}_backup.zip"),
        caption=f"📥 <b>Full Store Data Backup (.zip)</b>\n🆔 Snapshot: <code>{snap_id}</code>",
    )


@dp.message(F.document)
async def handle_vault_document_upload(message: Message):
    if not is_authorized_admin(message.from_user.id):
        return
    doc = message.document
    buf = io.BytesIO()
    await vault_bot.download(doc, destination=buf)
    raw_bytes = buf.getvalue()

    ok, bundle, reason = parse_snapshot_bytes(raw_bytes)
    if not ok or not bundle:
        return

    snap_id = save_snapshot_to_vault_db(raw_bytes, bundle)
    await message.answer(
        f"🗄️ <b>Snapshot Stored In Vault!</b>\n🆔 Snapshot ID: <code>{snap_id}</code>",
        reply_markup=vault_inline_kb(snap_id),
    )


@dp.callback_query(F.data.startswith("vault_do_restore:"))
async def cb_vault_do_restore(call: CallbackQuery):
    if not is_authorized_admin(call.from_user.id):
        return await call.answer("❌ Admin only!", show_alert=True)
    raw_b, bundle = get_latest_vault_snapshot()
    if not raw_b or not bundle:
        return await call.answer("❌ No snapshot found!", show_alert=True)

    applied_ok, applied_info = apply_bundle_to_main_db_if_present(bundle)
    snap_id = bundle.get("snapshot_id", "LATEST")
    await call.answer("✅ Restore triggered!", show_alert=False)
    await call.message.answer_document(
        document=BufferedInputFile(raw_b, filename=f"{snap_id}.psvault"),
        caption=(
            f"🔄 <b>Restore Package Sent ({snap_id})</b>\n"
            f"📊 {applied_info if applied_ok else 'Ready for Main Bot restore'}"
        ),
    )


@dp.callback_query(F.data.startswith("vault_do_download:"))
async def cb_vault_do_download(call: CallbackQuery):
    if not is_authorized_admin(call.from_user.id):
        return await call.answer("❌ Admin only!", show_alert=True)
    raw_b, bundle = get_latest_vault_snapshot()
    if not raw_b or not bundle:
        return await call.answer("❌ No snapshot found!", show_alert=True)
    zip_bytes = build_data_export_zip(raw_b, bundle)
    snap_id = bundle.get("snapshot_id", "SNAPSHOT")
    await call.answer("📥 Sending archive...", show_alert=False)
    await call.message.answer_document(
        document=BufferedInputFile(zip_bytes, filename=f"{snap_id}_backup.zip"),
        caption=f"📥 <b>Vault Data Archive:</b> <code>{snap_id}</code>",
    )


async def main():
    init_vault_db()
    await vault_bot.delete_webhook(drop_pending_updates=True)
    await dp.start_polling(vault_bot)


if __name__ == "__main__":
    asyncio.run(main())
