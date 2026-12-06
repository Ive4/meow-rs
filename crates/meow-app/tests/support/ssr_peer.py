"""Run the pinned ShadowsocksR fixture on current Python and OpenSSL."""

import collections
import collections.abc
import ctypes
import os
from pathlib import Path
import runpy
import sys


def main():
    checkout = Path(sys.argv[1]).resolve(strict=True)
    configuration = Path(sys.argv[2]).resolve(strict=True)
    library_path = Path(os.environ["MEOW_TEST_SSR_OPENSSL"]).resolve(strict=True)
    collections.MutableMapping = collections.abc.MutableMapping
    sys.path.insert(0, str(checkout))
    from shadowsocks.crypto import util

    dll_directory = None
    if os.name == "nt":
        dll_directory = os.add_dll_directory(str(library_path.parent))
    try:
        library = ctypes.CDLL(str(library_path))
        load_provider = getattr(library, "OSSL_PROVIDER_load", None)
        if load_provider is not None:
            load_provider.argtypes = (ctypes.c_void_p, ctypes.c_char_p)
            load_provider.restype = ctypes.c_void_p
            if not load_provider(None, b"default"):
                raise RuntimeError("OpenSSL default provider failed to load")
            # The SSR auth-chain reference uses RC4 inside the protocol.
            if not load_provider(None, b"legacy"):
                raise RuntimeError("OpenSSL legacy provider failed to load")
        original_find = util.find_library

        def find_library(names, symbol, library_name):
            if library_name == "libcrypto":
                return library if hasattr(library, symbol) else None
            return original_find(names, symbol, library_name)

        util.find_library = find_library
        from shadowsocks import obfs, shell

        read_json = shell.parse_json_in_str

        def parse_configuration(text):
            config = read_json(text)
            # The reference JSON loader encodes strings as bytes. Socket
            # binding and the HTTP obfs host list use text.
            for key in ("out_bind", "out_bindv6", "obfs_param"):
                if isinstance(config.get(key), bytes):
                    config[key] = config[key].decode("ascii")
            return config

        shell.parse_json_in_str = parse_configuration

        protocol_names = obfs.mu_protocol()
        # TCP tests membership with text, and UDP uses bytes for the same list.
        obfs.mu_protocol = lambda: protocol_names + [name.encode("ascii") for name in protocol_names]

        server = checkout / "shadowsocks" / "server.py"
        sys.argv = [str(server), "-c", str(configuration)]
        runpy.run_path(str(server), run_name="__main__")
    finally:
        if dll_directory is not None:
            dll_directory.close()


if __name__ == "__main__":
    main()
