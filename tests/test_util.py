#  vim: set fileencoding=utf-8 :

import re

import pytest
from ykman import __version__ as version
from ykman._cli.otp import parse_access_code_hex
from ykman.otp import format_oath_code, generate_static_pw, time_challenge
from ykman.scancodes import KEYBOARD_LAYOUT
from ykman._cli.util import ensure_restrictive_file_mode
from ykman.util import (
    InvalidPasswordError,
    _parse_pkcs12,
    is_pem,
    is_pkcs12,
    parse_certificates,
    parse_private_key,
)
from yubikit.core import InvalidPinError, Tlv, bytes2int
from yubikit.core.otp import modhex_decode, modhex_encode
from yubikit.management import FORM_FACTOR

from .util import open_file


def test_invalid_pin_exception_value_error():
    # Fail if InvalidPinError still inherits ValueError in ykman 6.0
    if int(version.split(".")[0]) != 5:
        assert not isinstance(InvalidPinError(3), ValueError)


def test_bytes2int():
    assert bytes2int(b"\x57") == 0x57
    assert bytes2int(b"\x12\x34") == 0x1234
    assert bytes2int(b"\xca\xfe\xd0\x0d") == 0xCAFED00D


@pytest.mark.parametrize(
    ("payload", "digits", "expected"),
    [
        (b"\0" * 20, None, "000000"),
        (b"\0" * 20, 8, "00000000"),
        (b"\x00\xbc\x61\x4e" + b"\0" * 16, None, "345678"),
        (b"\x49\x96\x02\xd2" + b"\0" * 16, 8, "34567890"),
    ],
)
def test_format_oath_code(payload, digits, expected):
    if digits is None:
        assert format_oath_code(payload) == expected
    else:
        assert format_oath_code(payload, digits) == expected


def test_parse_access_code_hex():
    assert parse_access_code_hex("010203040506") == b"\x01\x02\x03\x04\x05\x06"

    with pytest.raises(ValueError, match="Must be exactly 6 bytes."):
        parse_access_code_hex("010203")

    with pytest.raises(ValueError):
        parse_access_code_hex("not_hex")


def test_generate_static_pw():
    template = r"^[cbdefghijklnrtuvCBDEFGHIJKLNRTUV]{%d}$"
    for length in range(0, 38):
        pattern = re.compile(template % length)
        assert pattern.fullmatch(generate_static_pw(length)), (
            f"Length {length} failed regex check"
        )

    with pytest.raises(ValueError, match="Password length cannot be negative"):
        generate_static_pw(-1)

    all_chars = set(KEYBOARD_LAYOUT.MODHEX.value.keys())
    with pytest.raises(
        ValueError, match="No valid characters available for password generation"
    ):
        generate_static_pw(10, blocklist=all_chars)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("", b""),
        ("dteffuje", b"\x2d\x34\x4e\x83"),
        (
            "hknhfjbrjnlnldnhcujvddbikngjrtgh",
            b"\x69\xb6\x48\x1c\x8b\xab\xa2\xb6\x0e\x8f\x22\x17\x9b\x58\xcd\x56",
        ),
    ],
)
def test_modhex_decode(value, expected):
    assert modhex_decode(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (b"", ""),
        (b"\x2d\x34\x4e\x83", "dteffuje"),
        (
            b"\x69\xb6\x48\x1c\x8b\xab\xa2\xb6\x0e\x8f\x22\x17\x9b\x58\xcd\x56",
            "hknhfjbrjnlnldnhcujvddbikngjrtgh",
        ),
    ],
)
def test_modhex_encode(value, expected):
    assert modhex_encode(value) == expected


def test_parse_tlvs():
    tlvs = Tlv.parse_list(b"\x00\x02\xd0\x0d\xa1\x00\xfe\x04\xfe\xed\xfa\xce")
    assert len(tlvs) == 3

    assert tlvs[0].tag == 0
    assert tlvs[0].length == 2
    assert tlvs[0].value == b"\xd0\x0d"

    assert tlvs[1].tag == 0xA1
    assert tlvs[1].length == 0
    assert tlvs[1].value == b""

    assert tlvs[2].tag == 0xFE
    assert tlvs[2].length == 4
    assert tlvs[2].value == b"\xfe\xed\xfa\xce"


@pytest.mark.parametrize(
    ("timestamp", "expected"),
    [
        (0, b"\0" * 8),
        (12345678, b"\x00\x00\x00\x00\x00\x06G\x82"),
        (1484223461.2644958, b"\x00\x00\x00\x00\x02\xf2\xeaC"),
    ],
)
def test_time_challenge(timestamp, expected):
    assert time_challenge(timestamp) == expected


def test_tlv():
    assert Tlv(b"\xfe\6foobar") == Tlv(0xFE, b"foobar")

    tlv1 = Tlv(b"\0\5hello")
    tlv2 = Tlv(0xFE, b"")
    tlv3 = Tlv(0x12, b"hi" * 200)

    assert tlv1 == b"\0\5hello"
    assert tlv2 == b"\xfe\0"
    assert tlv3 == b"\x12\x82\x01\x90" + b"hi" * 200
    assert tlv1 + tlv2 + tlv3 == b"\0\5hello\xfe\0\x12\x82\x01\x90" + b"hi" * 200


def test_is_pkcs12_type_check():
    with pytest.raises(TypeError):
        is_pkcs12(None)


@pytest.mark.parametrize(
    "filename",
    [
        "rsa_2048_key.pem",
        "rsa_2048_key_encrypted.pem",
        "rsa_2048_cert.pem",
    ],
)
def test_is_pkcs12_rejects_pem_material(filename):
    with open_file(filename) as fh:
        assert not is_pkcs12(fh.read())


def test_is_pkcs12_accepts_pkcs12_blobs():
    with open_file("rsa_2048_key_cert.pfx") as rsa_2048_key_cert_pfx:
        data = rsa_2048_key_cert_pfx.read()

    assert is_pkcs12(data)
    parse_private_key(data, None)
    parse_certificates(data, None)

    with open_file("rsa_2048_key_cert_encrypted.pfx") as encrypted_pfx:
        assert is_pkcs12(encrypted_pfx.read())


def test_parse_pkcs12():
    with open_file("rsa_2048_key_cert.pfx") as rsa_2048_key_cert_pfx:
        data = rsa_2048_key_cert_pfx.read()

    key, certs = _parse_pkcs12(data, None)
    assert key is not None
    assert len(certs) == 1


def test_parse_private_key_encrypted_pem_raises_invalid_password_error():
    with open_file("rsa_2048_key_encrypted.pem") as fh:
        data = fh.read()

    with pytest.raises(InvalidPasswordError):
        parse_private_key(data, None)

    with pytest.raises(InvalidPasswordError):
        parse_private_key(data, b"wrong-password")


def test_parse_private_key_encrypted_pkcs8_raises_invalid_password_error():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.backends import default_backend

    key = rsa.generate_private_key(65537, 2048, default_backend())
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(b"secret"),
    )

    with pytest.raises(InvalidPasswordError):
        parse_private_key(pem, None)

    with pytest.raises(InvalidPasswordError):
        parse_private_key(pem, b"wrong-password")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (b"just a byte string", False),
        (None, False),
        ("rsa_2048_key.pem", True),
        ("rsa_2048_key_encrypted.pem", True),
        ("rsa_2048_cert.pem", True),
        ("rsa_2048_key_cert.pfx", False),
        ("rsa_2048_cert_metadata.pem", True),
        ("rsa_2048_key_cert_encrypted.pfx", False),
    ],
)
def test_is_pem(value, expected):
    if isinstance(value, str):
        with open_file(value) as fh:
            contents = fh.read()
    else:
        contents = value
    assert bool(is_pem(contents)) is expected


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (0x00, FORM_FACTOR.UNKNOWN),
        (0x01, FORM_FACTOR.USB_A_KEYCHAIN),
        (0x02, FORM_FACTOR.USB_A_NANO),
        (0x03, FORM_FACTOR.USB_C_KEYCHAIN),
        (0x04, FORM_FACTOR.USB_C_NANO),
        (0x05, FORM_FACTOR.USB_C_LIGHTNING),
        (0x99, FORM_FACTOR.UNKNOWN),
    ],
)
def test_form_factor_from_code(code, expected):
    assert FORM_FACTOR.from_code(code) == expected


def test_form_factor_from_code_rejects_invalid_type():
    with pytest.raises(ValueError):
        FORM_FACTOR.from_code("im a string")


def test_ensure_restrictive_file_mode(tmp_path):
    import os
    import stat

    test_file = tmp_path / "test.file"
    test_file.write_text("test")
    if os.name == "posix":
        os.chmod(test_file, 0o644)

    with open(test_file, "r+") as f:
        ensure_restrictive_file_mode(f)

    if os.name == "posix":
        mode = test_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_click_prompt_strips_crlf(monkeypatch):
    import io
    import sys
    from ykman._cli.util import click_prompt

    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(sys, "stdin", io.StringIO("secretpass123\r\n"))

    res = click_prompt("Enter password")
    assert res == "secretpass123"


def test_secret_key_prompts_hide_input(monkeypatch):
    import ykman._cli.oath as oath_module
    import ykman._cli.hsmauth as hsmauth_module
    import ykman._cli.otp as otp_module

    prompts = []

    def mock_click_prompt(prompt, **kwargs):
        prompts.append((prompt, kwargs))
        if "secret key" in prompt.lower():
            return "abba"
        if "enc key" in prompt.lower():
            return "01020304050607080102030405060708"
        if "oath uri" in prompt.lower():
            return "otpauth://totp/Example:user?secret=JBSWY3DPEHPK3PXP"
        return "dummy"

    monkeypatch.setattr(oath_module, "click_prompt", mock_click_prompt)
    monkeypatch.setattr(hsmauth_module, "click_prompt", mock_click_prompt)
    monkeypatch.setattr(otp_module, "click_prompt", mock_click_prompt)

    # Test hsmauth symmetric key prompt
    key = hsmauth_module._prompt_symmetric_key("ENC key")
    assert key == bytes.fromhex("01020304050607080102030405060708")

    # Test otp chalresp interactive secret key prompt via click runner
    from click.testing import CliRunner
    from unittest.mock import MagicMock
    runner = CliRunner()
    mock_info = MagicMock()
    mock_info.version = (5, 4, 3)
    mock_session = MagicMock()
    monkeypatch.setattr(otp_module, "_get_session", lambda ctx, types=None: mock_session)
    runner.invoke(
        otp_module.chalresp,
        ["2"],
        obj={"device": MagicMock(), "info": mock_info, "access_code": None},
        catch_exceptions=False,
    )

    # Test oath uri interactive prompt
    runner.invoke(
        oath_module.uri,
        [],
        obj={"fips_unready": False},
    )

    # Verify hide_input=True was passed to click_prompt for all
    assert len(prompts) >= 3
    for prompt_str, kwargs in prompts:
        if (
            "secret key" in prompt_str.lower()
            or "enc key" in prompt_str.lower()
            or "oath uri" in prompt_str.lower()
        ):
            assert kwargs.get("hide_input") is True


def test_ensure_restrictive_file_mode_flushes_buffer(tmp_path):
    import os
    import stat

    test_file = tmp_path / "buffered.file"
    if os.name == "posix":
        # Create file with 0o644
        with open(test_file, "w") as f:
            f.write("initial")
        os.chmod(test_file, 0o644)

        with open(test_file, "w") as f:
            f.write("secret buffered data")
            # Size on disk should be 0 or old data before flush
            ensure_restrictive_file_mode(f)
            # After ensure_restrictive_file_mode, f.flush() was executed
            assert test_file.read_text() == "secret buffered data"
            mode = test_file.stat().st_mode
            assert stat.S_IMODE(mode) == 0o600


def test_scp_cred_file_mode_on_error(tmp_path):
    import os
    import stat
    from click.testing import CliRunner
    from ykman._cli.__main__ import cli

    key_file = tmp_path / "scp_key.pem"
    key_file.write_text("dummy scp private key")
    if os.name == "posix":
        os.chmod(key_file, 0o644)

    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["--scp", str(key_file), "info"],
    )

    assert result.exit_code != 0
    if os.name == "posix":
        mode = key_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_openpgp_import_certificate_file_mode_on_error(tmp_path):
    import os
    import stat
    from click.testing import CliRunner
    from ykman._cli.openpgp import import_certificate

    cert_file = tmp_path / "cert.pem"
    cert_file.write_text("dummy certificate content")
    if os.name == "posix":
        os.chmod(cert_file, 0o644)

    runner = CliRunner()
    result = runner.invoke(
        import_certificate,
        ["att", str(cert_file)],
        obj={"session": None},
    )

    assert result.exit_code != 0
    if os.name == "posix":
        mode = cert_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_oath_import_pskc_file_mode_on_error(tmp_path):
    import os
    import stat
    from click.testing import CliRunner
    from ykman._cli.oath import import_pskc

    pskc_file = tmp_path / "test.pskc"
    pskc_file.write_text("invalid pskc content")
    if os.name == "posix":
        os.chmod(pskc_file, 0o644)

    runner = CliRunner()
    result = runner.invoke(
        import_pskc,
        [str(pskc_file)],
        obj={"session": None},
    )

    assert result.exit_code != 0
    if os.name == "posix":
        mode = pskc_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_ensure_restrictive_file_mode_fifo_ignored(tmp_path):
    import os
    import stat

    if os.name != "posix":
        pytest.skip("FIFO test only applicable on POSIX")

    fifo_path = tmp_path / "test.fifo"
    os.mkfifo(fifo_path)
    os.chmod(fifo_path, 0o644)

    # Open FIFO non-blocking
    fd = os.open(fifo_path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "r") as f:
        ensure_restrictive_file_mode(f)

    mode = fifo_path.stat().st_mode
    assert stat.S_IMODE(mode) == 0o644


def test_piv_import_key_file_mode_on_error(tmp_path):
    import os
    import stat
    from click.testing import CliRunner
    from ykman._cli.piv import import_key

    privkey_file = tmp_path / "privkey.pem"
    privkey_file.write_text("dummy key material")
    if os.name == "posix":
        os.chmod(privkey_file, 0o644)

    runner = CliRunner()
    result = runner.invoke(
        import_key,
        ["9a", str(privkey_file)],
        obj={"fips_unready": True},
    )

    assert result.exit_code != 0
    assert "YubiKey FIPS must be in FIPS approved mode" in str(result.exception)
    if os.name == "posix":
        mode = privkey_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_openpgp_import_key_encrypted(tmp_path):
    from click.testing import CliRunner
    from unittest.mock import MagicMock
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.backends import default_backend
    from ykman._cli.openpgp import import_key

    key = rsa.generate_private_key(65537, 2048, default_backend())
    password = b"secret-pass"
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password),
    )

    key_file = tmp_path / "enc_key.pem"
    key_file.write_bytes(pem)

    mock_session = MagicMock()

    runner = CliRunner()
    result = runner.invoke(
        import_key,
        ["att", str(key_file), "-a", "12345678", "-p", "secret-pass"],
        obj={"session": mock_session},
    )

    assert result.exit_code == 0
    assert "Private key imported for slot ATT" in result.output
    mock_session.verify_admin.assert_called_once_with("12345678")
    mock_session.put_key.assert_called_once()

    mock_session.reset_mock()
    result_prompt = runner.invoke(
        import_key,
        ["att", str(key_file), "-a", "12345678"],
        input="secret-pass\n",
        obj={"session": mock_session},
    )

    assert result_prompt.exit_code == 0
    assert "Private key imported for slot ATT" in result_prompt.output


def test_piv_import_certificate_file_mode_on_error(tmp_path):
    import os
    import stat
    from click.testing import CliRunner
    from ykman._cli.piv import import_certificate

    cert_file = tmp_path / "cert.pem"
    cert_file.write_text("dummy cert material")
    if os.name == "posix":
        os.chmod(cert_file, 0o644)

    runner = CliRunner()
    result = runner.invoke(
        import_certificate,
        ["9a", str(cert_file)],
        obj={"session": None},
    )

    assert result.exit_code != 0
    if os.name == "posix":
        mode = cert_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_openpgp_import_key_file_mode_on_error(tmp_path):
    import os
    import stat
    from click.testing import CliRunner
    from ykman._cli.openpgp import import_key

    privkey_file = tmp_path / "privkey.pem"
    privkey_file.write_text("dummy key material")
    if os.name == "posix":
        os.chmod(privkey_file, 0o644)

    runner = CliRunner()
    result = runner.invoke(
        import_key,
        ["att", str(privkey_file)],
        obj={"session": None},
    )

    assert result.exit_code != 0
    if os.name == "posix":
        mode = privkey_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_hsmauth_export_file_mode(tmp_path):
    import os
    import stat
    from unittest.mock import MagicMock
    from click.testing import CliRunner
    from ykman._cli.hsmauth import export

    pubkey_file = tmp_path / "pubkey.pem"
    mock_session = MagicMock()
    mock_session.get_public_key.side_effect = Exception("Export error")

    runner = CliRunner()
    result = runner.invoke(
        export,
        ["label1", str(pubkey_file)],
        obj={"session": mock_session},
    )

    assert result.exit_code != 0
    if os.name == "posix":
        mode = pubkey_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_hsmauth_import_file_mode(tmp_path):
    import os
    import stat
    from click.testing import CliRunner
    from ykman._cli.hsmauth import import_credential

    privkey_file = tmp_path / "privkey.pem"
    privkey_file.write_text("dummy key material")
    if os.name == "posix":
        os.chmod(privkey_file, 0o644)

    runner = CliRunner()
    result = runner.invoke(
        import_credential,
        ["label1", str(privkey_file)],
        obj={"fips_unready": True},
    )

    assert result.exit_code != 0
    assert "YubiKey FIPS must be in FIPS approved mode" in str(result.exception)
    if os.name == "posix":
        mode = privkey_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_piv_generate_key_file_mode_on_error(tmp_path):
    import os
    import stat
    from click.testing import CliRunner
    from ykman._cli.piv import generate_key

    out_file = tmp_path / "pubkey.pem"
    runner = CliRunner()
    result = runner.invoke(
        generate_key,
        ["9a", str(out_file)],
        obj={"fips_unready": True},
    )

    assert result.exit_code != 0
    assert "YubiKey FIPS must be in FIPS approved mode" in str(result.exception)
    if os.name == "posix":
        mode = out_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_piv_csr_file_mode_before_prompt(tmp_path):
    import os
    import stat
    from unittest.mock import MagicMock
    from click.testing import CliRunner
    from ykman._cli.piv import generate_certificate_signing_request

    pub_key_file = tmp_path / "pub.pem"
    pub_key_file.write_text(
        "-----BEGIN PUBLIC KEY-----\n"
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1234\n"
        "-----END PUBLIC KEY-----\n"
    )
    csr_file = tmp_path / "out.csr"

    mock_session = MagicMock()
    mock_session.get_slot_metadata.side_effect = Exception("Metadata error")

    runner = CliRunner()
    result = runner.invoke(
        generate_certificate_signing_request,
        ["9a", str(pub_key_file), str(csr_file), "--subject", "CN=Test"],
        obj={
            "session": mock_session,
            "pivman_data": MagicMock(),
        },
    )

    assert result.exit_code != 0
    if os.name == "posix":
        mode = csr_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_openpgp_attest_file_mode_before_prompt(tmp_path):
    import os
    import stat
    from unittest.mock import MagicMock
    from click.testing import CliRunner
    from ykman._cli.openpgp import attest

    cert_file = tmp_path / "attest.crt"
    mock_session = MagicMock()
    mock_session.get_certificate.side_effect = Exception("Cert error")

    runner = CliRunner()
    result = runner.invoke(
        attest,
        ["sig", str(cert_file), "-P", "123456"],
        obj={"session": mock_session},
    )

    assert result.exit_code != 0
    if os.name == "posix":
        mode = cert_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_securitydomain_generate_key_file_mode_on_auth_error(tmp_path):
    import os
    import stat
    from click.testing import CliRunner
    from ykman._cli.securitydomain import generate_key

    out_file = tmp_path / "sd_pubkey.pem"
    runner = CliRunner()
    result = runner.invoke(
        generate_key,
        ["SCP11a", "1", str(out_file)],
        obj={"authenticated": False},
    )

    assert result.exit_code != 0
    assert "This command requires authentication" in str(result.exception)
    if os.name == "posix":
        mode = out_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_ensure_restrictive_file_mode_hsmauth_import(tmp_path):
    import os
    import stat
    import click

    key_file = tmp_path / "private_key.pem"
    key_file.write_text("dummy private key")
    if os.name == "posix":
        os.chmod(key_file, 0o644)

    click_file_param = click.File("rb")
    f = click_file_param.convert(str(key_file), None, None)
    try:
        ensure_restrictive_file_mode(f)
    finally:
        f.close()

    if os.name == "posix":
        mode = key_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_ensure_restrictive_file_mode_securitydomain_import(tmp_path):
    import os
    import stat
    from click.testing import CliRunner
    from ykman._cli.securitydomain import import_key

    privkey_file = tmp_path / "privkey.pem"
    privkey_file.write_text("dummy key material")
    if os.name == "posix":
        os.chmod(privkey_file, 0o644)

    runner = CliRunner()
    result = runner.invoke(
        import_key,
        ["SCP11a", "1", str(privkey_file)],
        obj={"authenticated": True, "session": None},
    )

    assert result.exit_code != 0
    if os.name == "posix":
        mode = privkey_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600


def test_ensure_restrictive_file_mode_click_file(tmp_path):
    import os
    import stat
    import click

    test_file = tmp_path / "test_click.file"
    test_file.write_text("test")
    if os.name == "posix":
        os.chmod(test_file, 0o644)

    click_file_param = click.File("wb")
    f = click_file_param.convert(str(test_file), None, None)
    try:
        ensure_restrictive_file_mode(f)
    finally:
        f.close()

    if os.name == "posix":
        mode = test_file.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600
