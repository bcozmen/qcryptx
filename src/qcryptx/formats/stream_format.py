import json
import struct


MAGIC = b"PYCS"
VERSION = 1

# Magic + version + header length
PREFIX_FORMAT = ">4sBI"
PREFIX_SIZE = struct.calcsize(PREFIX_FORMAT)

# Record types
CHUNK_RECORD = 1
FINAL_RECORD = 255

# Chunk record:
# type + chunk index + plaintext length
CHUNK_HEADER_FORMAT = ">BQI"
CHUNK_HEADER_SIZE = struct.calcsize(CHUNK_HEADER_FORMAT)

# Final record:
# type + chunk count + total plaintext length
FINAL_HEADER_FORMAT = ">BQQ"
FINAL_HEADER_SIZE = struct.calcsize(FINAL_HEADER_FORMAT)


def encode_header(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")

def decode_header(data: bytes) -> dict:
    header = json.loads(data.decode("utf-8"))

    if not isinstance(header, dict):
        raise ValueError("Invalid stream header.")

    return header

def encode_prefix(header: bytes) -> bytes:
    return struct.pack(PREFIX_FORMAT, MAGIC, VERSION, len(header))

def read_exact(file, size: int) -> bytes:
    """Read exactly size bytes or raise EOFError."""
    result = bytearray()

    while len(result) < size:
        chunk = file.read(size - len(result))

        if not chunk:
            raise EOFError("Unexpected end of stream.")

        result.extend(chunk)

    return bytes(result)
