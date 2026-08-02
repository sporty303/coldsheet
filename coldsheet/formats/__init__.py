"""Backup-sheet format implementations.

Each module here knows how to parse and decrypt one wallet-backup format.
New formats (e.g. other hardware-wallet paper backups) can be added alongside
``blocktrail_v3`` without touching the crypto or BIP32 layers.
"""
