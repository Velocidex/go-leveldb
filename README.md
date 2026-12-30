# go-leveldb

Pure-Go, read-only forensic parser for LevelDB stores (`.log` WAL, `.ldb`/`.sst` SSTables, `CURRENT`, and `MANIFEST-*`).

Built for endpoint digital forensics and incident response (including Chromium and Electron `Local Storage`, `Session Storage`, and `*.indexeddb.leveldb` stores using custom comparators such as `idb_cmp1`) without opening a live LevelDB engine, acquiring `LOCK`, or copying directories to temporary disk storage.

## Overview

- **Minimal dependencies**: Go standard library (`hash/crc32` Castagnoli, `os.Root`) plus `github.com/golang/snappy v1.0.0`.
- **Comparator-agnostic physical recovery**: Scans WAL frames and SSTable blocks sequentially without invoking user comparator callbacks (`Comparator` from `MANIFEST` is reported as metadata, never required for extraction).
- **Record status classification**:
  - `Live`: Highest-sequence `Value` across a complete active `MANIFEST` and WAL set.
  - `Deleted`: Observed `Deletion` tombstone, or an older `Value` shadowed by an observed winning `Deletion` tombstone (`Type == Value && Status == Deleted` isolates recoverable deleted values; reflects observed tombstones rather than guaranteeing no missing file re-created the key).
  - `Superseded`: Older `Value` shadowed by a newer observed winning `Value`.
  - `Orphaned`: Entry recovered from a `.ldb`/`.sst`/`.log` file not referenced by a valid active `MANIFEST`.
  - `Indeterminate`: Entry decoded, but store-wide `Live` status cannot be guaranteed (missing/corrupt `CURRENT`/`MANIFEST`, missing/unreadable active table or WAL, truncated file list, or keys overflowing the `MaxKeyIndexBytes` index budget; when `MANIFEST` is valid, in-budget observed `Deleted` tombstones and `Superseded` chains remain preserved).
  - `Unclassified`: Single-file scan (`ScanFile` / `ParseWAL` / `ParseSSTable`) or `Options{RawOnly: true}`.
- **Accessor I/O**: Accepts a two-method `parser.Store` (`io.ReaderAt`) interface plus `parser.NewSeekReaderAt` (256 KiB sequential read-ahead over `io.ReadSeeker`) so virtual filesystems (`ntfs`, `raw_ntfs`, `vss`, `zip`) stream directly without temporary local copies.
- **Bounded memory & resync**: Enforces pre-allocation Snappy `DecodedLen` caps, prefix-expansion budgets, non-overlapping SSTable block intervals, and 2-pass key-index memory bounded by `MaxKeyIndexBytes` (32 MiB soft cap; `-raw` and single-file modes run in constant memory). Corrupt frames or blocks emit byte-offset `Warning` records and resynchronize at the next frame or restart point.

## Scope & Non-Goals

- **Chromium `idb_cmp1` and IndexedDB records**: Implements `idb_cmp1` key ordering and canonicalization (`CompareIDBKeys`, `CanonicalizeIDBKey`) so `WalkStore` reconciles `-0.0`/`+0.0` and variable-width key prefixes, along with IndexedDB key, schema metadata, `BlobEntry`, and Blink/V8 `SerializedScriptValue` decoding (`DecodeIDBKey`, `DecodeIDBValue`).
- **Non-goals**: External `*.indexeddb.blob` file reassembly, RocksDB formats (`0x88e241b785f4cff7` is explicitly flagged and rejected), point-lookup indexes, and write paths.

## Library Usage

```go
store, err := parser.OpenOSStore("/path/to/leveldb")
if err != nil {
    return err
}
defer store.Close()

summary, err := parser.WalkStore(ctx, store, parser.Options{
    OnWarning: func(w parser.Warning) {
        log.Printf("%s %s@%d: %s", w.Code, w.File, w.Offset, w.Msg)
    },
}, func(rec parser.Record) error {
    // rec.Key and rec.Value are isolated slices owned by the caller.
    return nil
})
```

Single carved or standalone files (`.ldb`, `.sst`, `.log`, or unnumbered carved fragments) can be scanned directly via `parser.ScanFile`.

## CLI Usage

`cmd/go-leveldb` streams homogeneous NDJSON `Record` rows to `stdout` (with warnings and store summary written to `stderr`, or included on `stdout` via `-events`):

```bash
# Stream all records from a LevelDB directory:
go run ./cmd/go-leveldb /path/to/leveldb

# Filter recoverable deleted values and tombstones:
go run ./cmd/go-leveldb -state Deleted /path/to/leveldb

# Inspect a single carved .ldb/.log fragment or MANIFEST-* file:
go run ./cmd/go-leveldb /path/to/000042.ldb
go run ./cmd/go-leveldb /path/to/MANIFEST-000001
```

## Provenance & License

Licensed under `Apache-2.0`. Adapted from Ziqi Xiao's MIT-licensed `starshield-forensics` parser, which was written from the LevelDB log and table format documentation; no code is derived from `syndtr/goleveldb` or `google/leveldb`.
