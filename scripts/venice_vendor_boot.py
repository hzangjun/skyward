import argparse
import hashlib
import json
from pathlib import Path
import struct


# venice（Xiaomi 18 / SM8950）：恢复内容是 vendor_boot 里 type=2 的 recovery 片段。
# 用法：venice_vendor_boot.py extract vendor_boot_b.img prebuilt/vendor_boot
DEVICE = "venice"
DTB_NAME = "venice.dtb"


PARTITION_SIZE = 134217728   # 实测：vendor_boot_b = 128 MiB


def align(value, page):
    return (value + page - 1) // page * page


def digest(data):
    return hashlib.sha256(data).hexdigest()


def section(raw, offset, size):
    if offset < 0 or size < 0 or offset + size > len(raw):
        raise ValueError("Image section exceeds its bounds")
    return raw[offset:offset + size]


def parse(raw):
    if len(raw) < 4096 or raw[:8] != b"VNDRBOOT":
        raise ValueError("Expected a vendor_boot image")
    version, page = struct.unpack_from("<II", raw, 8)
    if version != 4 or page != 4096:
        raise ValueError(DEVICE + " requires a v4 header and 4096-byte pages")
    ramdisk_size = struct.unpack_from("<I", raw, 24)[0]
    hsize, dtbsize, _, tablesize, count, esize, bcsize = struct.unpack_from("<IIQIIII", raw, 2096)
    if hsize != 2128 or esize < 108 or not 1 <= count <= 32 or tablesize != count * esize:
        raise ValueError("Invalid vendor ramdisk table")
    rstart = align(hsize, page)
    dtbstart = align(rstart + ramdisk_size, page)
    tstart = align(dtbstart + dtbsize, page)
    bcstart = align(tstart + tablesize, page)
    data_end = align(bcstart + bcsize, page)
    section(raw, 0, data_end)
    result = {"header": raw[:hsize], "page": page, "partition_size": len(raw),
              "dtb": section(raw, dtbstart, dtbsize),
              "bootconfig": section(raw, bcstart, bcsize), "fragments": [],
              "data_end": data_end, "vbmeta": b""}
    extents = []
    for i in range(count):
        entry = section(raw, tstart + i * esize, esize)
        size, offset, kind = struct.unpack_from("<III", entry)
        if size == 0 or offset + size > ramdisk_size:
            raise ValueError("Invalid vendor ramdisk extent")
        if any(offset < end and offset + size > begin for begin, end in extents):
            raise ValueError("Overlapping vendor ramdisk fragments")
        extents.append((offset, offset + size))
        name = entry[12:44].split(b"\0", 1)[0].decode("ascii")
        result["fragments"].append({"entry": entry, "name": name, "type": kind,
                                    "data": section(raw, rstart + offset, size)})
    if len([f for f in result["fragments"] if f["type"] == 2]) != 1:
        raise ValueError("Expected exactly one recovery fragment")
    if raw[-64:-60] == b"AVBf":
        _, major, minor, original, vbstart, vbsize, reserved = struct.unpack_from(">4sIIQQQ28s", raw, len(raw) - 64)
        if major != 1 or minor != 0 or data_end > original or original > vbstart or vbstart + vbsize > len(raw) - 64:
            raise ValueError("Invalid or overlapping AVB footer")
        result["vbmeta"] = section(raw, vbstart, vbsize)
        if result["vbmeta"][:4] != b"AVB0":
            raise ValueError("Missing vbmeta header")
        result["footer_reserved"] = reserved
    result.setdefault("footer_reserved", bytes(28))
    return result


def verify_source_hash(raw, vbmeta):
    auth = struct.unpack_from(">Q", vbmeta, 12)[0]
    offset, size = struct.unpack_from(">QQ", vbmeta, 96)
    descriptors = section(vbmeta, 256 + auth + offset, size)
    pos = 0
    matches = []
    while pos < len(descriptors):
        tag, length = struct.unpack_from(">QQ", descriptors, pos)
        item = section(descriptors, pos, length + 16)
        if tag == 2:
            image_size, algorithm, nl, sl, dl, _, _ = struct.unpack_from(">Q32sIIII60s", item, 16)
            name = section(item, 132, nl).decode()
            if name == "vendor_boot":
                algorithm = algorithm.split(b"\0", 1)[0].decode()
                salt = section(item, 132 + nl, sl)
                expected = section(item, 132 + nl + sl, dl)
                actual = hashlib.new(algorithm, salt + section(raw, 0, image_size)).digest()
                matches.append(actual == expected)
        pos += length + 16
    return matches == [True]


def extract(source, directory):
    raw = source.read_bytes()
    parsed = parse(raw)
    if (PARTITION_SIZE and len(raw) != PARTITION_SIZE) or not verify_source_hash(raw, parsed["vbmeta"]):
        raise ValueError("参考 vendor_boot 与原厂 AVB 描述符不匹配（分区尺寸或哈希不对）")
    directory.mkdir(parents=True, exist_ok=True)
    manifest = {"schema": 1, "device": DEVICE, "partition_size": len(raw),
                "source_sha256": digest(raw), "source_avb_hash_verified": True,
                "header": "header.bin", "dtb": "venice.dtb", "bootconfig": "bootconfig.bin",
                "vbmeta": "vbmeta.bin", "footer_reserved": parsed["footer_reserved"].hex(),
                "files": {}, "fragments": []}
    blobs = {"header.bin": parsed["header"], "venice.dtb": parsed["dtb"],
             "bootconfig.bin": parsed["bootconfig"], "vbmeta.bin": parsed["vbmeta"]}
    for index, fragment in enumerate(parsed["fragments"]):
        entry = {"entry": fragment["entry"].hex(), "type": fragment["type"], "name": fragment["name"]}
        if fragment["type"] != 2:
            name = f"ramdisk-{index}.lz4"
            blobs[name] = fragment["data"]
            entry["file"] = name
        manifest["fragments"].append(entry)
    for name, data in blobs.items():
        (directory / name).write_bytes(data)
        manifest["files"][name] = {"bytes": len(data), "sha256": digest(data)}
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def load_components(directory):
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if (manifest["device"] != DEVICE or not manifest["source_avb_hash_verified"]
            or (PARTITION_SIZE and manifest["partition_size"] != PARTITION_SIZE)):
        raise ValueError("参考组件不是经过核对的 " + DEVICE + " 原机镜像")
    blobs = {}
    for name, info in manifest["files"].items():
        path = directory / name
        if path.resolve().parent != directory.resolve():
            raise ValueError("Invalid component path")
        data = path.read_bytes()
        if len(data) != info["bytes"] or digest(data) != info["sha256"]:
            raise ValueError("Changed reference component: " + name)
        blobs[name] = data
    return manifest, blobs


def pack(directory, recovery):
    manifest, blobs = load_components(directory)
    if recovery[:4] not in (b"\x02\x21\x4c\x18", b"\x04\x22\x4d\x18"):
        raise ValueError("Recovery fragment must be LZ4-compressed")
    header = bytearray(blobs[manifest["header"]])
    page = struct.unpack_from("<I", header, 12)[0]
    ramdisks = bytearray()
    table = bytearray()
    for fragment in manifest["fragments"]:
        payload = recovery if fragment["type"] == 2 else blobs[fragment["file"]]
        entry = bytearray.fromhex(fragment["entry"])
        struct.pack_into("<II", entry, 0, len(payload), len(ramdisks))
        ramdisks.extend(payload)
        table.extend(entry)
    struct.pack_into("<I", header, 24, len(ramdisks))
    struct.pack_into("<I", header, 2112, len(table))
    output = bytearray(header)
    output.extend(b"\0" * (align(len(output), page) - len(output)))
    for data in (ramdisks, blobs[manifest["dtb"]], table, blobs[manifest["bootconfig"]]):
        output.extend(data)
        output.extend(b"\0" * (align(len(output), page) - len(output)))
    original_size = len(output)
    vbmeta = blobs[manifest["vbmeta"]]
    if original_size + len(vbmeta) > manifest["partition_size"] - 64:
        overflow = original_size + len(vbmeta) + 64 - manifest["partition_size"]
        raise ValueError(f"恢复片段 {len(recovery)} 字节，超出原厂保留预算 {overflow} 字节（换更大分区或减小 cpio）")
    output.extend(vbmeta)
    output.extend(b"\0" * (manifest["partition_size"] - 64 - len(output)))
    output.extend(struct.pack(">4sIIQQQ28s", b"AVBf", 1, 0, original_size, original_size, len(vbmeta), bytes.fromhex(manifest["footer_reserved"])))
    output = bytes(output)
    checked = check(directory, output, recovery)
    return output, checked


def check(directory, raw, recovery=None):
    manifest, blobs = load_components(directory)
    image = parse(raw)
    if len(raw) != manifest["partition_size"] or len(image["fragments"]) != len(manifest["fragments"]):
        raise ValueError("Partition size or fragment count changed")
    invariants = {
        "dtb_unchanged": image["dtb"] == blobs[manifest["dtb"]],
        "bootconfig_unchanged": image["bootconfig"] == blobs[manifest["bootconfig"]],
        "vbmeta_unchanged": image["vbmeta"] == blobs[manifest["vbmeta"]],
    }
    header = bytearray(image["header"])
    reference = bytearray(blobs[manifest["header"]])
    header[24:28] = reference[24:28]
    invariants["header_preserved_except_ramdisk_size"] = header == reference
    for index, (actual, expected) in enumerate(zip(image["fragments"], manifest["fragments"])):
        template = bytes.fromhex(expected["entry"])
        invariants[f"fragment_{index}_identity_unchanged"] = actual["entry"][8:] == template[8:]
        if expected["type"] != 2:
            invariants[f"fragment_{index}_unchanged"] = actual["data"] == blobs[expected["file"]]
        elif recovery is not None:
            invariants["aera_ramdisk_matches_build"] = actual["data"] == recovery
    if not all(invariants.values()):
        raise ValueError("Preservation check failed: " + json.dumps(invariants))
    return {"device": DEVICE, "partition": "vendor_boot", "bytes": len(raw), "sha256": digest(raw),
            "reference_sha256": manifest["source_sha256"], "checks": invariants,
            "vbmeta_sha256": digest(image["vbmeta"]), "reference_avb_hash_verified": True,
            "oem_hash_matches_modified_image": verify_source_hash(raw, image["vbmeta"]),
            "oem_resigned": False, "runtime_verified": False,
            "fragments": [{"name": f["name"], "type": f["type"], "bytes": len(f["data"]), "sha256": digest(f["data"])} for f in image["fragments"]]}


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    extraction = commands.add_parser("extract")
    extraction.add_argument("source", type=Path)
    extraction.add_argument("directory", type=Path)
    packing = commands.add_parser("pack")
    packing.add_argument("--components", required=True, type=Path)
    group = packing.add_mutually_exclusive_group(required=True)
    group.add_argument("--built-vendor-boot", type=Path)
    group.add_argument("--ramdisk", type=Path)
    packing.add_argument("--output", required=True, type=Path)
    packing.add_argument("--report", required=True, type=Path)
    inspection = commands.add_parser("check")
    inspection.add_argument("--components", required=True, type=Path)
    inspection.add_argument("image", type=Path)
    args = parser.parse_args()
    if args.command == "extract":
        result = extract(args.source, args.directory)
    elif args.command == "check":
        result = check(args.components, args.image.read_bytes())
    else:
        if args.built_vendor_boot:
            built = parse(args.built_vendor_boot.read_bytes())
            recovery = next(f["data"] for f in built["fragments"] if f["type"] == 2)
        else:
            recovery = args.ramdisk.read_bytes()
        raw, result = pack(args.components, recovery)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(raw)
        args.report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
