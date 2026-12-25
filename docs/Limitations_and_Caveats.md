# Resource Usage and Security Notes

## Beta Software ##

Although this software is unlikely to harm any wallet files, **you are strongly encouraged to only run it with copies of your wallets**. In particular, this software is distributed **WITHOUT ANY WARRANTY**; please see the accompanying GPLv2 licensing terms for more details.

Because this software is beta software, and also because it interacts with other beta software, it’s entirely possible that it may fail to find a password which it’s been correctly configure by you to find.

## Resource Usage ##

### Memory ###

Before *btcrecover* starts a search, it determines how many passwords it's about to try, so that it can display an ETA, and so that it can refuse to start a search which would take longer than `--max-eta`:

 * If there are more than about a million, it calculates how many there are. This is instant, no matter how many there are. The result is exact for most tokenlists and seeds. It's an approximation (displayed as `about`) if there could be duplicates, or if there are typos, length limits or regular expressions. It's usually slightly too high, because duplicates are only found during the search; the ETA is adjusted while this happens.
 * If there are fewer, or if they can't be calculated, it generates and counts all of them first. For example, this is required if typos are combined with `--regex-only`, or for `--truncate-length`. If this takes more than a few seconds, `Counting passwords` is displayed along with the reason.

Use `--exact-count` to always count them. The `--no-eta` option disables both, but then there is no ETA, and `--max-eta` is ignored.

By default, *btcrecover* also remembers all the passwords it has generated, so that no password is tried twice. This duplicate checking can take **a lot** of memory, about 200 bytes per password, but in some circumstances it can also save a lot of time. It happens while the passwords are counted, or else during the search. You can disable it with the `--no-dupchecks` option.

If your PC's memory is almost full, *btcrecover* turns duplicate checking off by itself, displays a notice, and continues with the search. No passwords are missed because of this, but some might be tried more than once. Please note:

 * If you later continue such a search with `--skip`, you must also add `--no-dupchecks` as described in the notice, otherwise some passwords could be missed. This isn't required if you use `--autosave`.
 * If a search is divided between servers with `--worker`, all of them must agree on what's a duplicate, so it can't be turned off during the search. In this case the search ends with an error instead. Use `--no-dupchecks` on all of the servers if you divide a large search.

Before the main search begins *btcrecover* runs a short benchmark to estimate how
quickly passwords or seeds can be checked. The timed measurement normally targets
about 0.5 seconds, with additional time for setup and warm-up. A single slow batch
can exceed that target. Use `--pre-start-seconds <seconds>` with a value below 0.5
to shorten the timed measurement, or use `--pre-start-seconds 0` or
`--skip-pre-start` to skip ETA calibration. Skipping it may reduce ETA accuracy.

This calibration is separate from [automatic backend selection](GPU_Acceleration.md#automatic-backend-selection-default).
`--skip-pre-start` does not disable the CPU/GPU comparison performed by
`--backend auto`. To avoid both benchmarks, select an explicit backend, such as
`--backend cpu`, and add `--skip-pre-start`.

You may want to always use a single `--no-dupchecks` option when working with MultiBit Classic or Electrum wallets because the duplicate checking can actually decrease CPU efficiency (and always decreases memory efficiency) with these wallets in many cases.

If you specify `--no-dupchecks` more than once, it will disable even more of the duplicate checking logic:

 * 1 time - disables the most comprehensive and also the most memory intensive duplicate checking
 * 2 times - disables duplicate checking that rarely consumes much memory relative to the time it saves, although it may if the tokenlist file has a large number of tokens on relatively few lines with at least one but relatively few identical tokens
 * 3 times - disables duplicate checking which consumes very little memory relative to the duplicates it can potentially find; it's almost never useful to use this level
 * 4 times - disables duplicate checking which consumes no additional memory; it's never useful to use this level (and it's only available for debugging purposes)

### CPU ###

By default, *btcrecover* tries to use as much CPU time as is available and spare. You can use the `--threads` option to decrease the number of worker threads (which defaults to the number of logical processors in your system) if you'd like to decrease CPU usage (but also the guess rate).

With MultiBit or Electrum wallets, *btcrecover* may not be able to efficiently use more than four or five CPU cores, sometimes even less depending on the contents of the tokenlist and the chosen typos. Specifying the `--no-dupchecks` option may help improve CPU usage and therefore the password guess rate in many cases with these two wallet types, and using slightly fewer or slightly greater `--threads` might also help. The only way to find out is to experiment.

*btcrecover* places itself in the lowest CPU priority class to minimize disruption to your PC while searching.

## Security Issues ##

Most Bitcoin wallet software goes to great lengths to protect your wallet password while it's stored unencrypted. *btcrecover* does not. This includes, but is not limited to:

 * you must create the tokenlist file which will probably have lots of sensitive password information in it, and save it to an unencrypted file;
 * no attempt is made to overwrite sensitive password information in RAM during or after running;
 * unless you use the `--no-dupchecks` option, a large amount of sensitive password information is stored in RAM temporarily, is not securely overwritten, and is very likely swapped out to the paging file where it could remain for a long time even after *btcrecover* has exited.

None of these issues are intentionally malicious, they should be considered security bugs. There are no workarounds for them, short of only running *btcrecover* inside a VM on a hard disk drive (not a solid-state drive) and securely deleting the VM once finished, all of which is far beyond the scope of this tutorial...
