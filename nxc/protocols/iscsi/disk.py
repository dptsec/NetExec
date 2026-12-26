import struct

# (name, offset, magic) of volume signatures in the first HEAD bytes
SIGNATURES = [
    ("NTFS", 3, b"NTFS    "),
    ("ReFS", 3, b"ReFS\x00"),
    ("exFAT", 3, b"EXFAT   "),
    ("BitLocker", 3, b"-FVE-FS-"),
    ("FAT32", 82, b"FAT32   "),
    ("FAT", 54, b"FAT1"),
    ("XFS", 0, b"XFSB"),
    ("LUKS", 0, b"LUKS\xba\xbe"),
    ("LVM2", 512, b"LABELONE"),
    ("swap", 4086, b"SWAPSPACE2"),
    ("Btrfs", 65600, b"_BHRfS_M"),
    ("ext", 1080, b"\x53\xef"),
]
HEAD = 65608
# VMFS keeps its volume header 1 MiB in
VMFS_OFFSET, VMFS_MAGIC = 1 << 20, b"\x0d\xd0\x01\xc0"


def format_size(size):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024:
            return f"{size:.1f}{unit}"
        size /= 1024
    return f"{size:.1f}PB"


def identify(read, block_size, start=0):
    """Name the filesystem or volume format that starts at block start, or None"""
    head = read(start, -(-HEAD // block_size))
    for name, offset, magic in SIGNATURES:
        if head[offset:offset + len(magic)] == magic:
            return name
    return "VMFS" if read(start + VMFS_OFFSET // block_size, 1)[:4] == VMFS_MAGIC else None


def describe(read, block_size):
    """
    Summarise a disk as its filesystem, or as its partitions and theirs.
    read(lba, count) returns the blocks, or fewer past the end of the disk.
    """
    partitions = []
    # https://uefi.org/specs/UEFI/2.10/05_GUID_Partition_Table_Format.html
    gpt = read(1, 1)
    if gpt[:8] == b"EFI PART" and len(gpt) >= 88:
        table = "GPT"
        entries_lba, count, size = struct.unpack_from("<QII", gpt, 72)
        count, size = min(count, 128), min(size, 512)
        entries = read(entries_lba, -(-count * size // block_size))
        for number in range(1, count + 1):
            entry = entries[(number - 1) * size:number * size]
            if len(entry) >= 48 and any(entry[:16]):
                first, last = struct.unpack_from("<QQ", entry, 32)
                partitions.append((number, first, last - first + 1))
    else:
        name = identify(read, block_size)
        mbr = read(0, 1)
        if name or mbr[510:512] != b"\x55\xaa":
            return name or "-"
        table = "MBR"
        for number in range(1, 5):
            kind, first, blocks = struct.unpack_from("<B3xII", mbr, 434 + number * 16)
            if kind:
                partitions.append((number, first, blocks))
    return f"{table}: " + (", ".join(f"p{number} {identify(read, block_size, first) or 'unknown'} {format_size(blocks * block_size)}" for number, first, blocks in partitions) or "no partitions")
