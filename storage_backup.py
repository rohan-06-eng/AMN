#!/usr/bin/env python3
"""
storage_backup.py - Back up an Azure Storage Account into ONE zip file, then keep it
locally, in a different storage account, or both (you choose with two True/False flags).

What goes into the zip:
  blobs/<container>/<blob path>      every blob of every container   (INCLUDE_BLOBS)
  files/<share>/<file path>          every file of every Azure Files share  (INCLUDE_FILE_SHARES)
  tables/<table>.jsonl               every table, one JSON entity per line  (INCLUDE_TABLES)
  manifest.json                      what was backed up (sizes, counts, container metadata, errors)
(Queues are not included: they only hold short-lived messages.)

The zip is streamed straight to disk, so memory use stays small even for large accounts.
NOTE: the zip is always built on local disk first (a temp folder if STORE_LOCAL is False),
so you need free disk space of about the compressed size of the data.

Install:   pip install azure-identity azure-storage-blob azure-storage-file-share azure-data-tables
Auth:      DefaultAzureCredential (run `az login`)  OR  a connection string (key / SAS).
Roles:     SOURCE  -> Storage Blob Data Reader, Storage File Data Privileged Reader,
                      Storage Table Data Reader  (or use a connection string)
           DEST    -> Storage Blob Data Contributor (or use a connection string)
Network:   if the storage firewall / private endpoint blocks you, run from an allowed network.

Examples:
  python storage_backup.py --source-account mystorageuat --local --remote \
         --dest-account mybackupstorage --dest-container backups
  python storage_backup.py --source-account mystorageuat --local --no-remote
  python storage_backup.py --source-account mystorageuat --no-local --remote --dest-account mybackupstorage
"""
import argparse
import hashlib
import json
import os
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

# ======================================================================================
#                                   EDIT HERE (optional)
# ======================================================================================
STORE_LOCAL = True            # keep the zip on this machine
STORE_REMOTE = True           # upload the zip to the DIFFERENT storage account below
                              # (both can be True; at least one must be True)

LOCAL_DIR = "./storage_backups"

SOURCE_ACCOUNT = ""           # storage account to back up, e.g. "stmyappuat"
SOURCE_CONN_STR = ""          # optional; or env var SOURCE_STORAGE_CONNECTION_STRING

DEST_ACCOUNT = ""             # storage account to receive the zip, e.g. "stbackupprod"
DEST_CONN_STR = ""            # optional; or env var DEST_STORAGE_CONNECTION_STRING
DEST_CONTAINER = "backups"    # created automatically if missing
DEST_PREFIX = ""              # optional "folder" in the container, e.g. "uat/"

INCLUDE_BLOBS = True
INCLUDE_FILE_SHARES = True
INCLUDE_TABLES = True

ENDPOINT_SUFFIX = "core.windows.net"   # change only for sovereign clouds
# ======================================================================================

CHUNK = 4 * 1024 * 1024


def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def clean(name):
    """Make a safe path inside the zip."""
    return "/".join(p for p in name.replace("\\", "/").split("/") if p not in ("", ".", ".."))


def zip_time(dt):
    try:
        t = dt.timetuple()[:6]
        return t if t[0] >= 1980 else (1980, 1, 1, 0, 0, 0)
    except Exception:
        return time.localtime()[:6]


def human(n):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.1f} {u}"
        n /= 1024


_cred = None


def credential():
    global _cred
    if _cred is None:
        from azure.identity import DefaultAzureCredential
        _cred = DefaultAzureCredential()
    return _cred


# --------------------------------------------------------------------------------------
# service clients
# --------------------------------------------------------------------------------------
def blob_service(account, conn):
    from azure.storage.blob import BlobServiceClient
    if conn:
        return BlobServiceClient.from_connection_string(conn)
    return BlobServiceClient(f"https://{account}.blob.{ENDPOINT_SUFFIX}", credential=credential())


def share_service(account, conn):
    from azure.storage.fileshare import ShareServiceClient
    if conn:
        return ShareServiceClient.from_connection_string(conn)
    return ShareServiceClient(f"https://{account}.file.{ENDPOINT_SUFFIX}", credential=credential(),
                              token_intent="backup")


def table_service(account, conn):
    from azure.data.tables import TableServiceClient
    if conn:
        return TableServiceClient.from_connection_string(conn)
    return TableServiceClient(endpoint=f"https://{account}.table.{ENDPOINT_SUFFIX}", credential=credential())


# --------------------------------------------------------------------------------------
# zip writer (streams, never loads whole files in memory)
# --------------------------------------------------------------------------------------
class ZipOut:
    def __init__(self, path):
        self.zf = zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, allowZip64=True, compresslevel=6)

    def add_stream(self, arcname, chunks, mtime=None):
        zi = zipfile.ZipInfo(arcname, date_time=zip_time(mtime) if mtime else time.localtime()[:6])
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o644 << 16
        size = 0
        with self.zf.open(zi, "w", force_zip64=True) as dest:
            for c in chunks:
                dest.write(c)
                size += len(c)
        return size

    def add_text(self, arcname, text):
        self.zf.writestr(arcname, text)

    def close(self):
        self.zf.close()


# --------------------------------------------------------------------------------------
# backup of each service
# --------------------------------------------------------------------------------------
def backup_blobs(svc, z, manifest, only, exclude):
    for cont in svc.list_containers(include_metadata=True):
        if cont.name in exclude or (only and cont.name not in only):
            continue
        cc = svc.get_container_client(cont.name)
        count, total = 0, 0
        manifest["containers"].append({"name": cont.name, "metadata": cont.metadata,
                                       "public_access": cont.public_access})
        log(f"Container: {cont.name}")
        for b in cc.list_blobs():
            if b.name.endswith("/") and not b.size:          # folder marker
                continue
            arc = f"blobs/{cont.name}/{clean(b.name)}"
            try:
                stream = cc.download_blob(b.name)
                n = z.add_stream(arc, stream.chunks(), b.last_modified)
                count += 1
                total += n
                manifest["blobs"].append({"container": cont.name, "name": b.name, "size": n,
                                          "content_type": b.content_settings.content_type,
                                          "blob_type": str(b.blob_type), "access_tier": str(b.blob_tier)})
                log(f"   + {b.name}  ({human(n)})")
            except Exception as e:
                manifest["errors"].append({"item": f"blob {cont.name}/{b.name}", "error": str(e)})
                log(f"   ! FAILED {b.name}: {e}")
        log(f"   -> {count} blobs, {human(total)}")


def backup_shares(svc, z, manifest, only):
    for sh in svc.list_shares():
        if only and sh.name not in only:
            continue
        sc = svc.get_share_client(sh.name)
        log(f"File share: {sh.name}")
        stats = {"count": 0, "bytes": 0}

        def walk(dc, rel):
            for item in dc.list_directories_and_files():
                path = f"{rel}/{item['name']}" if rel else item["name"]
                if getattr(item, "is_directory", False):
                    walk(dc.get_subdirectory_client(item["name"]), path)
                    continue
                try:
                    fc = dc.get_file_client(item["name"])
                    n = z.add_stream(f"files/{sh.name}/{clean(path)}", fc.download_file().chunks())
                    stats["count"] += 1
                    stats["bytes"] += n
                    log(f"   + {path}  ({human(n)})")
                except Exception as e:
                    manifest["errors"].append({"item": f"file {sh.name}/{path}", "error": str(e)})
                    log(f"   ! FAILED {path}: {e}")

        walk(sc.get_directory_client(""), "")
        manifest["file_shares"].append({"name": sh.name, "files": stats["count"], "bytes": stats["bytes"]})
        log(f"   -> {stats['count']} files, {human(stats['bytes'])}")


def backup_tables(svc, z, manifest):
    for t in svc.list_tables():
        tc = svc.get_table_client(t.name)
        counter = {"n": 0}

        def lines():
            for ent in tc.list_entities():
                counter["n"] += 1
                yield (json.dumps(dict(ent), default=str) + "\n").encode("utf-8")

        log(f"Table: {t.name}")
        try:
            z.add_stream(f"tables/{clean(t.name)}.jsonl", lines())
            manifest["tables"].append({"name": t.name, "entities": counter["n"]})
            log(f"   -> {counter['n']} entities")
        except Exception as e:
            manifest["errors"].append({"item": f"table {t.name}", "error": str(e)})
            log(f"   ! FAILED table {t.name}: {e}")


# --------------------------------------------------------------------------------------
# destinations
# --------------------------------------------------------------------------------------
def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def upload_remote(zip_path, sha, dest_account, dest_conn, container, prefix):
    from azure.core.exceptions import ResourceExistsError
    svc = blob_service(dest_account, dest_conn)
    cc = svc.get_container_client(container)
    try:
        cc.create_container()
        log(f"Created destination container '{container}'")
    except ResourceExistsError:
        pass
    blob_name = f"{prefix}{zip_path.name}"
    size = zip_path.stat().st_size
    log(f"Uploading {human(size)} to {svc.account_name}/{container}/{blob_name} ...")
    with open(zip_path, "rb") as f:
        cc.upload_blob(blob_name, f, overwrite=True, max_concurrency=4, metadata={"sha256": sha},
                       connection_timeout=600)
    remote_size = cc.get_blob_client(blob_name).get_blob_properties().size
    if remote_size != size:
        raise RuntimeError(f"Upload size mismatch: local {size} vs remote {remote_size}")
    log("Upload verified (size matches).")
    return f"https://{svc.account_name}.blob.{ENDPOINT_SUFFIX}/{container}/{blob_name}"


# --------------------------------------------------------------------------------------
def main():
    B = argparse.BooleanOptionalAction
    ap = argparse.ArgumentParser(description="Zip a whole storage account; store locally and/or remotely")
    ap.add_argument("--local", action=B, default=None, help="keep zip locally (overrides STORE_LOCAL)")
    ap.add_argument("--remote", action=B, default=None, help="upload zip to another storage account")
    ap.add_argument("--local-dir")
    ap.add_argument("--source-account")
    ap.add_argument("--source-conn-str")
    ap.add_argument("--dest-account")
    ap.add_argument("--dest-conn-str")
    ap.add_argument("--dest-container")
    ap.add_argument("--dest-prefix")
    ap.add_argument("--blobs", action=B, default=None)
    ap.add_argument("--files", action=B, default=None, help="Azure Files shares")
    ap.add_argument("--tables", action=B, default=None)
    ap.add_argument("--containers", help="comma list: only these blob containers")
    ap.add_argument("--shares", help="comma list: only these file shares")
    a = ap.parse_args()

    pick = lambda arg, const: const if arg is None else arg
    store_local = pick(a.local, STORE_LOCAL)
    store_remote = pick(a.remote, STORE_REMOTE)
    local_dir = a.local_dir or LOCAL_DIR
    src_acc = a.source_account or SOURCE_ACCOUNT
    src_conn = a.source_conn_str or SOURCE_CONN_STR or os.environ.get("SOURCE_STORAGE_CONNECTION_STRING", "")
    dst_acc = a.dest_account or DEST_ACCOUNT
    dst_conn = a.dest_conn_str or DEST_CONN_STR or os.environ.get("DEST_STORAGE_CONNECTION_STRING", "")
    dst_cont = a.dest_container or DEST_CONTAINER
    dst_prefix = a.dest_prefix if a.dest_prefix is not None else DEST_PREFIX
    if dst_prefix and not dst_prefix.endswith("/"):
        dst_prefix += "/"
    inc_blobs = pick(a.blobs, INCLUDE_BLOBS)
    inc_files = pick(a.files, INCLUDE_FILE_SHARES)
    inc_tables = pick(a.tables, INCLUDE_TABLES)
    only_cont = {x.strip() for x in a.containers.split(",")} if a.containers else set()
    only_share = {x.strip() for x in a.shares.split(",")} if a.shares else set()

    if not (store_local or store_remote):
        sys.exit("Nothing to do: set STORE_LOCAL and/or STORE_REMOTE to True.")
    if not (src_acc or src_conn):
        sys.exit("Set SOURCE_ACCOUNT (or SOURCE_CONN_STR) / --source-account.")
    if store_remote and not (dst_acc or dst_conn):
        sys.exit("STORE_REMOTE is True: set DEST_ACCOUNT (or DEST_CONN_STR) / --dest-account.")

    blob_svc = blob_service(src_acc, src_conn)
    account = blob_svc.account_name
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    zip_name = f"{account}_{stamp}.zip"

    tmp_dir = None
    if store_local:
        out_dir = Path(local_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
    else:
        tmp_dir = tempfile.TemporaryDirectory(prefix="storage_backup_")
        out_dir = Path(tmp_dir.name)
    zip_path = out_dir / zip_name

    manifest = {"source_account": account, "created_utc": stamp, "containers": [], "blobs": [],
                "file_shares": [], "tables": [], "errors": []}

    # never zip the backup container into itself when source and destination are the same account
    exclude = set()
    if store_remote and (dst_acc == account or (dst_conn and blob_service("", dst_conn).account_name == account)):
        exclude.add(dst_cont)

    log(f"Backing up storage account '{account}' -> {zip_path}")
    z = ZipOut(zip_path)
    try:
        if inc_blobs:
            backup_blobs(blob_svc, z, manifest, only_cont, exclude)
        if inc_files:
            try:
                backup_shares(share_service(src_acc, src_conn), z, manifest, only_share)
            except Exception as e:
                manifest["errors"].append({"item": "file shares (service)", "error": str(e)})
                log(f"! File shares skipped: {e}")
        if inc_tables:
            try:
                backup_tables(table_service(src_acc, src_conn), z, manifest)
            except Exception as e:
                manifest["errors"].append({"item": "tables (service)", "error": str(e)})
                log(f"! Tables skipped: {e}")
        z.add_text("manifest.json", json.dumps(manifest, indent=2, default=str))
    finally:
        z.close()

    sha = sha256_of(zip_path)
    size = zip_path.stat().st_size
    log(f"Zip created: {human(size)}  sha256={sha}")
    results = []
    exit_code = 1 if manifest["errors"] else 0

    if store_local:
        Path(str(zip_path) + ".sha256").write_text(f"{sha}  {zip_name}\n")
        results.append(f"LOCAL : {zip_path.resolve()}")

    if store_remote:
        try:
            results.append("REMOTE: " + upload_remote(zip_path, sha, dst_acc, dst_conn, dst_cont, dst_prefix))
        except Exception as e:
            log(f"! REMOTE UPLOAD FAILED: {e}")
            results.append(f"REMOTE: FAILED ({e})")
            exit_code = 1
            if not store_local:          # keep the zip so the work isn't lost
                keep = Path(local_dir)
                keep.mkdir(parents=True, exist_ok=True)
                os.replace(zip_path, keep / zip_name)
                results.append(f"LOCAL : kept as fallback at {(keep / zip_name).resolve()}")

    if tmp_dir:
        tmp_dir.cleanup()

    print("\n================ SUMMARY ================")
    print(f"Blobs: {len(manifest['blobs'])}   Shares: {len(manifest['file_shares'])}   "
          f"Tables: {len(manifest['tables'])}   Errors: {len(manifest['errors'])}")
    for r in results:
        print(r)
    for e in manifest["errors"][:20]:
        print(f"  error: {e['item']} -> {e['error'][:150]}")
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
