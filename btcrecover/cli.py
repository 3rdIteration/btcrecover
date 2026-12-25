"""Console entry points for the password and seed recovery tools.

The logic here used to live in the top-level ``btcrecover.py`` and
``seedrecover.py`` launcher scripts. It was moved into the package so that:

* the behaviour is importable and testable rather than trapped in a
  ``if __name__ == "__main__"`` block, and
* ``pyproject.toml`` can expose real ``console_scripts`` entry points.

The top-level launcher scripts now simply run the Python-version gate in
``compatibility_check`` and delegate to the functions below, so behaviour for
``python btcrecover.py ...`` is unchanged.
"""

import json
import multiprocessing
import sys

from btcrecover import btcrpass, btcrseed, success_alert
from btcrecover.safe_output import escape_unprintable_characters, safe_print

__all__ = [
    "password_recovery_main",
    "seed_recovery_main",
    "password_console_entry",
    "seed_console_entry",
    "print_encoded_result",
    "print_result",
    "print_result_notices",
]

# Exit code for each api result status, matching the human-readable CLI paths:
# a found or exhausted search is a clean exit; an interrupt or error is not.
_STATUS_EXIT_CODE = {
    "found": 0,
    "not_found": 0,
    "interrupted": 1,
    "error": 1,
}


def _emit_json_result(result):
    """Print *result* as one JSON object on stdout and return the exit code."""
    safe_print(json.dumps(result.to_dict()))
    return _STATUS_EXIT_CODE.get(result.status, 1)

_DONATION_LINES = (
    "If this tool helped you to recover funds, please consider donating 1% of what you recovered, in your crypto of choice to:",
    "BTC: 37N7B7sdHahCXTcMJgEnHz7YmiR4bEqCrS ",
    "BCH: qpvjee5vwwsv78xc28kwgd3m9mnn5adargxd94kmrt ",
    "LTC: M966MQte7agAzdCZe5ssHo7g9VriwXgyqM ",
    "ETH: 0x72343f2806428dbbc2C11a83A1844912184b4243 ",
)


def print_result(label, html_label, result):
    """Print the password or seed which was found. This never fails, no matter which characters are in it.

    If there are any unusual ones, it's also printed with these encoded, because they might not be
    displayed correctly.
    """
    safe_print(label, result)
    print_encoded_result(html_label, result)


def print_encoded_result(html_label, result):
    """Print the password or seed with all unusual characters encoded, if there are any"""
    if any(ord(c) < 32 or ord(c) > 126 for c in result):
        safe_print(html_label, result.encode("ascii", "xmlcharrefreplace").decode())


def print_result_notices():
    """Print what else the user should know, e.g. why --dump-privkeys failed"""
    for notice in btcrpass.result_notices:
        safe_print("\nWarning:", notice)


def _join_active_children():
    # Wait for any remaining child processes to exit cleanly (to avoid error
    # messages from gc).
    for process in multiprocessing.active_children():
        process.join(1.0)


def password_recovery_main(argv=None):
    """Run the password recovery tool. Returns the process exit code."""
    if argv is None:
        argv = sys.argv[1:]
    escape_unprintable_characters()

    if "--json" in argv:
        from btcrecover import api

        result = api.recover_password(argv, quiet=True)
        return _emit_json_result(result)

    print()
    print(
        "Starting",
        btcrpass.full_version(),
        file=sys.stderr if any(a.startswith("--listp") for a in argv) else sys.stdout,
    )  # --listpass

    try:
        btcrpass.parse_arguments(argv)
    except OSError as e:  # e.g. a file which doesn't exist
        btcrpass.error_exit(e)
    try:
        (password_found, not_found_msg) = btcrpass.main()
    except btcrpass.WorkerInitializationError as e:
        btcrpass.exit_with_initialization_error(e)

    if isinstance(password_found, str):
        success_alert.start_success_beep()
        safe_print()
        for line in _DONATION_LINES:
            safe_print(line)
        safe_print()
        safe_print("Find me on Reddit @ https://www.reddit.com/user/Crypto-Guide")
        safe_print()
        safe_print(
            "You may also consider donating to Gurnec, who created and maintained this tool until late 2017 @ 3Au8ZodNHPei7MQiSVAWb7NB2yqsb48GW4"
        )
        safe_print()
        print_result("Password found:", "HTML Encoded Password:  ", "'" + password_found + "'")
        print_result_notices()
        success_alert.wait_for_user_to_stop()
        retval = 0

    elif not_found_msg:
        safe_print(not_found_msg, file=sys.stderr if btcrpass.args.listpass else sys.stdout)
        success_alert.beep_failure_once()
        retval = 0

    else:
        success_alert.beep_failure_once()
        retval = 1  # An error occurred or Ctrl-C was pressed

    _join_active_children()
    success_alert.stop_success_beep()
    return retval


def seed_recovery_main(argv=None):
    """Run the seed/mnemonic recovery tool. Returns the process exit code."""
    if argv is None:
        argv = sys.argv[1:]
    escape_unprintable_characters()

    if "--json" in argv:
        from btcrecover import api

        result = api.recover_seed(argv, quiet=True)
        return _emit_json_result(result)

    print()
    print("Starting", btcrseed.full_version())

    btcrseed.register_autodetecting_wallets()
    try:
        mnemonic_sentence, path_coin = btcrseed.main(argv)
    except FileNotFoundError as e:
        btcrpass.error_exit(e)
    except btcrpass.WorkerInitializationError as e:
        btcrpass.exit_with_initialization_error(e)

    if mnemonic_sentence:
        success_alert.start_success_beep()
        if not btcrseed.tk_root:  # if the GUI is not being used
            safe_print()
            safe_print(
                "If this tool helped you to recover funds, please consider donating 1% of what you recovered, in your crypto of choice to:")
            safe_print("BTC: 37N7B7sdHahCXTcMJgEnHz7YmiR4bEqCrS ")
            safe_print("BCH: qpvjee5vwwsv78xc28kwgd3m9mnn5adargxd94kmrt ")
            safe_print("LTC: M966MQte7agAzdCZe5ssHo7g9VriwXgyqM ")
            safe_print("ETH: 0x72343f2806428dbbc2C11a83A1844912184b4243 ")

            # Selective donation addresses depending on the path being recovered
            # (to avoid spamming the dialogue with every coin).
            if path_coin == 28:
                safe_print("VTC: vtc1qxauv20r2ux2vttrjmm9eylshl508q04uju936n ")

            if path_coin == 22:
                safe_print("MONA: mona1q504vpcuyrrgr87l4cjnal74a4qazes2g9qy8mv ")

            if path_coin == 5:
                safe_print("DASH: Xx2umk6tx25uCWp6XeaD5f7CyARkbemsZG ")

            if path_coin == 121:
                safe_print("ZEN: znUihTHfwm5UJS1ywo911mdNEzd9WY9vBP7 ")

            if path_coin == 3:
                safe_print("DOGE: DMQ6uuLAtNoe5y6DCpxk2Hy83nYSPDwb5T ")

            safe_print()
            safe_print("Find me on Reddit @ https://www.reddit.com/user/Crypto-Guide")
            safe_print()
            safe_print(
                "You may also consider donating to Gurnec, who created and maintained this tool until late 2017 @ 3Au8ZodNHPei7MQiSVAWb7NB2yqsb48GW4")
            safe_print()
            print_result("Seed found:", "HTML Encoded Seed:", mnemonic_sentence)
            print_result_notices()
            if isinstance(btcrseed.loaded_wallet, btcrseed.WalletSLIP39Seed):
                safe_print(
                    "NOTE: SLIP39 seed recovery matches checksums, so needs to be manually verified"
                )

        if not btcrseed.tk_root:
            success_alert.wait_for_user_to_stop()

        if btcrseed.tk_root:      # if the GUI is being used
            print_encoded_result("HTML Encoded Seed:", mnemonic_sentence)
            btcrseed.show_mnemonic_gui(mnemonic_sentence, path_coin)

        retval = 0

    else:
        success_alert.beep_failure_once()
        if mnemonic_sentence is None:
            retval = 1  # An error occurred or Ctrl-C was pressed inside btcrseed.main()
        else:
            retval = 0  # "Seed not found" has already been printed by btcrseed.main()

    _join_active_children()
    success_alert.stop_success_beep()
    return retval


def password_console_entry():
    """``console_scripts`` entry point for the ``btcrecover`` command."""
    sys.exit(password_recovery_main())


def seed_console_entry():
    """``console_scripts`` entry point for the ``seedrecover`` command."""
    sys.exit(seed_recovery_main())
