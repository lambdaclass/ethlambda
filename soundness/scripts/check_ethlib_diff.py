#!/usr/bin/env python3
"""Hold `soundness/ethlib_vectors.txt` to EthLib's definitions.

The vectors file pins inputs to pure protocol functions together with what
EthLib's Lean definitions answer for them. ethlambda's own tests read the same
file and require its Rust functions to answer the same (see the file's
header), so the two meet here: a vector this script accepts and a Rust test
accepts is one on which ethlambda and EthLib agree.

This script does not run Lean. It carries a transliteration of each EthLib
definition the vectors exercise, written from the Lean text at the commit
`soundness/ethlib_manifest.toml` pins, and evaluates the vectors with it. Two
things keep that transliteration honest:

- Fingerprints. `PORTED` holds the SHA-256 of each transliterated
  declaration's Lean text, `PORTED_INSTANCES` that of each anonymous instance
  the transliteration relies on (the order of `Fork`), and `PINNED_CONSTANTS`
  the configuration, preset and constant values the transliteration
  hardcodes. With `--ethlib-root`, every one is read again from that checkout,
  so a change in EthLib fails here until the transliteration is read against
  the new text and the pins updated (`--fingerprints` prints the fingerprints
  at the checkout's `HEAD`). A value this script cannot evaluate fails rather
  than being guessed, and so does a declaration whose end it cannot place.
- Anchors. With `--ethlib-root`, the transliteration also replays the
  consensus-specs custody vectors EthLib's own test suite holds EthLib to
  (`tests/consensus/networking`), under both presets, and requires the
  `consensus-specs/...` vectors here to be exactly those cases.

Every file read from the checkout is read as its blob at the pinned commit:
git has to hold it there as a regular file, and the file on disk has to be a
regular file reached through no symbolic link below the checkout's root, of
the blob's size and byte for byte the blob. A directory listed has to hold
exactly what the commit's tree holds. So an edit in the working tree fails
whether or not git's index flags hide it from `git status`, and so do an
untracked file where one is read, a symbolic link to a copy of the right
bytes, and a FIFO, which is refused without being waited on. The checkout's
`HEAD` has to be the pinned commit; `--allow-commit-mismatch` makes only that
a warning. The manifest and every path this script reads are validated before
anything in the checkout is touched, and git runs with the repository and
configuration overrides of the caller's environment removed.

Without `--ethlib-root` the script needs nothing but this repository: it
checks every vector against the file's schema and the coverage it has to keep,
evaluates every vector, and checks that each row where ethlambda answers
otherwise than EthLib names a reason its inputs fit and gives an answer that
does differ, in an `ethlambda_` field the file defines for its component.

Needs Python 3.11 or later, for `tomllib`.

Usage: check_ethlib_diff.py [--ethlib-root PATH [--allow-commit-mismatch | --fingerprints]]
"""

import argparse
import collections
import hashlib
import os
import pathlib
import re
import stat
import subprocess
import sys
import unicodedata

# Checked before `tomllib` is imported, so an older Python says what it lacks
# rather than failing on the import.
if sys.version_info < (3, 11):
    sys.exit(f"check_ethlib_diff.py needs Python 3.11 or later (for tomllib); this is Python {sys.version.split()[0]}")

import tomllib  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
VECTORS = ROOT / "soundness" / "ethlib_vectors.txt"
MANIFEST = ROOT / "soundness" / "ethlib_manifest.toml"

# Every declaration transliterated below, with the SHA-256 of its Lean text
# (from its keyword line to the next line that starts in column 0) at the
# pinned commit. A symbol names one declaration of its file by its full name
# (namespaces included) or a dotted suffix of it.
PORTED = {
    "EthLib/Consensus/Enr.lean#mayDisconnect":
        "4938effde91b43c2115b1c168a9a0bf6e4d21121e9f778abb89f07c9e5cedb90",
    "EthLib/Consensus/DataAvailability/Custody.lean#firstUInt64":
        "20094365df75507f714ad21c55ea9ccc576836aba4a87debfdfcce1adbf198cb",
    "EthLib/Consensus/DataAvailability/Custody.lean#groupOfId":
        "347c5c5376a60c9c422edaa5dfd4a25a8b85b4f5ae833add0895d491213e381c",
    "EthLib/Consensus/DataAvailability/Custody.lean#collectGroups":
        "aef39310fbc97d61f8b4b81f8686ce321d1c96ede14d23b293cdc06732aaf300",
    "EthLib/Consensus/DataAvailability/Custody.lean#getCustodyGroups":
        "80ec73a91175164d11508eaf59931fa303fa1b8520095e3b063aea8c906b53d2",
    "EthLib/Consensus/DataAvailability/Custody.lean#computeColumnsForCustodyGroup":
        "b982db9f0f321495f3d021fa9c70a6bed6ea1e0f230faef327ca2df4c4b31afa",
    "EthLib/Consensus/DataAvailability/CustodyColumns.lean#getCustodyColumns":
        "32ad5ede9dce756e5213ce5a3dfb28e2f5dc29fadd438da51f0cec026e21c84d",
    "EthLib/Consensus/DataAvailability/Sampling.lean#samplingSize":
        "be85d27e3eb609ff74c62743410e2283080967aa74221a8bdb11e6638a2c2ee5",
    "EthLib/Consensus/DataAvailability/Sampling.lean#getSamplingColumns":
        "8174685f9b844e5a756dc107a6a245601435797867992473edf45c2e5daa5316",
    "EthLib/Consensus/Exports/Custody.lean#custodyFuel":
        "eace9e9dbfedb2524f0aa406d51e7edfcd6203246eefa4d8cd69028cfad64b83",
    "EthLib/Consensus/LightClient/Sync.lean#isBetterUpdate":
        "d186f183a28c246f3b269ba8b08b075889f43406763863d9fcd66bab3983258a",
    "EthLib/Consensus/Time.lean#computeEpochAtSlot":
        "c0ff71c1aac03bbcbd045d397914bba7d0f730b2a70a54bba496ed8eae67c11b",
    "EthLib/Consensus/Time.lean#computeSyncCommitteePeriod":
        "69e4119f05fa6f9126d69597a1459d151a2be7197645d90ab6c90bf830ec642a",
    "EthLib/Consensus/Time.lean#computeSyncCommitteePeriodAtSlot":
        "2fbbc9dd8dd79409d51fae39e8be9448232a9447e7e465e3bb57263d09cc5f1d",
    "EthLib/Consensus/LightClient/Containers.lean#finalizedRootGindex":
        "eba09a83e2f5348481619b03da2b915cb48ee8d88ee51a82faa40bed08a4cccb",
    "EthLib/Consensus/LightClient/Containers.lean#currentSyncCommitteeGindex":
        "ddec7e4e2c607e495bd9ed33ccac53b6d506dc6edbd30f9eee6cf61d4fa73e16",
    "EthLib/Consensus/LightClient/Containers.lean#nextSyncCommitteeGindex":
        "1a427d02e088a32c717af12f1131fceb347ff5aa6fc9f8f12d51866b64d8ed42",
    "EthLib/Consensus/LightClient/Containers.lean#EXECUTION_PAYLOAD_GINDEX":
        "844437cc312ec9dd5a982780cc5267e40019307e0818c8e5a2535dc3c911f75d",
    "EthLib/Consensus/LightClient/Containers.lean#EXECUTION_BLOCK_HASH_GINDEX":
        "2a61bbe4d4b90389c1c8b8ccb17229b0bb14c8c5246ce628c92d73b380428738",
    "EthLib/Consensus/LightClient/Containers.lean#EXECUTION_BLOCK_HASH_GINDEX_DENEB":
        "f0825f80dbea948ca3260ef49791578a692c3530aabc8a6a2d1ff0b9f437d4e6",
    "EthLib/Consensus/Enr.lean#nextDigestEpoch":
        "63407b6ba37d1ffafec45f51e16f23229e2e306cf4fd2778a348083dc1b8dfe2",
    "EthLib/Consensus/Enr.lean#enrForkId":
        "5bea056981eaba6bea8207f7358e8feab0ba7116b4588fcf6e838bcbff0e2bcf",
    "EthLib/Consensus/Enr.lean#nextForkDigest":
        "2fddd6f215fe2f2ae3ef0c98c2ba8aae75fa2c2a3f04d6eb6921cdfe188efad2",
    "EthLib/Consensus/Enr.lean#writesFuluEntries":
        "22e1b3976a84903333fbda38b90765f8bb487249e7c7fbfb1c14d8ae2c49a77f",
    "EthLib/Consensus/Enr.lean#consensusPairs":
        "9eea5a97e83f5e35dcadfbb63cb0933f3812caa5af8e5eb3b530fa683b511ef7",
    "EthLib/Consensus/ForkDigest.lean#digestEpochs":
        "1bab9600ef85283cbb78c4a35c0736a1e9ae940f6754e8a960ddd93ccbc12fc3",
    "EthLib/Consensus/ForkSchedule.lean#consensusForkAtEpoch":
        "908c7a52a3846ed620504c21eaa153ee7d4f9b7ed7f7538ecbc7c582fe19da4a",
    "EthLib/Consensus/ForkSchedule.lean#forkVersion":
        "085a155d19ea878c165eb141636d779daeef0234fce1798e0fac147e643e296a",
    "EthLib/Consensus/ForkSchedule.lean#computeForkVersion":
        "328e1d10de5c1d50a89b27e364c775cab683b0b15e490b122930fbd29a758c36",
    "EthLib/Consensus/Preset.lean#FIELD_ELEMENTS_PER_EXT_BLOB":
        "fb0bcfee732f86ff593fb4cb77d2351dd9f710bf265aa472e1b9badc3498e33c",
    "EthLib/Consensus/Preset.lean#CELLS_PER_EXT_BLOB":
        "30f5b80b8dd53a2affcd4f3fd6a7ab9f49f0898f3ad18b6cff532c1e7e7aaeec",
    "EthLib/Consensus/Preset.lean#NUMBER_OF_COLUMNS":
        "2153ebfe89c0209e950eb05d030b661d2711a679a8237692c8e74328b148f2a5",
    "EthLib/Consensus/LightClient/Containers.lean#EXECUTION_BLOCK_HASH_GINDEX_GLOAS":
        "c57e9dbd8f525c947e65c599554d78a73b3b02d7b43713640e776afbded8e7d2",
    "EthLib/Consensus/Constants.lean#FAR_FUTURE_EPOCH":
        "cb7df94c7a985c71fc638849b3244d73490d1292e2924bbb4a8bccf403a059fa",
    "EthLib/Consensus/ForkSchedule.lean#Fork.consensus":
        "42838201c1dc6d3090014cd4348e7852c22a09a070537c8e7c2f4028677597e1",
    "EthLib/Base/Fork.lean#Fork":
        "52863274818d566e62780dfaa6ee41a582e5e35d01018d2486d5346ab0138f2d",
}

# The anonymous instances the transliteration relies on, each named by its
# file and its header (the command's text up to its value, whitespace
# collapsed), with the SHA-256 of its Lean text as `PORTED` takes it. `Fork`'s
# order is its constructors' (fingerprinted above through `Fork`) only while
# these two compare constructor indices, which `FORKS` and `SCHEDULED_FORKS`
# below assume.
PORTED_INSTANCES = {
    "EthLib/Base/Fork.lean#instance : LT Fork":
        "e928357e9c93022ee11d0e1b6af998d407f557ed7497064a32cb61a043f602eb",
    "EthLib/Base/Fork.lean#instance : LE Fork":
        "70d226f31cbb98ab86648befd0b7a5d80ddbe0f5e73b08a3ca4b0959da7e893c",
}

# ---------------------------------------------------------------------------
# Configuration and presets, as EthLib's `Config.mainnet`/`Config.minimal`
# (Consensus/Config.lean) and `Preset.mainnet`/`Preset.minimal`
# (Consensus/Preset.lean) set them. `PINNED_CONSTANTS` names where each is
# read from, so that `--ethlib-root` checks every one.
# ---------------------------------------------------------------------------

NUMBER_OF_CUSTODY_GROUPS = 128
SAMPLES_PER_SLOT = 8
PRESETS = {
    "mainnet": {
        "FIELD_ELEMENTS_PER_BLOB": 4096,
        "FIELD_ELEMENTS_PER_CELL": 64,
        "SLOTS_PER_EPOCH": 32,
        "EPOCHS_PER_SYNC_COMMITTEE_PERIOD": 256,
        "SYNC_COMMITTEE_SIZE": 512,
    },
    "minimal": {
        "FIELD_ELEMENTS_PER_BLOB": 4096,
        "FIELD_ELEMENTS_PER_CELL": 64,
        "SLOTS_PER_EPOCH": 8,
        "EPOCHS_PER_SYNC_COMMITTEE_PERIOD": 8,
        "SYNC_COMMITTEE_SIZE": 32,
    },
}
for _values in PRESETS.values():
    # Preset.lean#NUMBER_OF_COLUMNS: CELLS_PER_EXT_BLOB, which is
    # FIELD_ELEMENTS_PER_EXT_BLOB (twice FIELD_ELEMENTS_PER_BLOB) / FIELD_ELEMENTS_PER_CELL.
    _values["NUMBER_OF_COLUMNS"] = 2 * _values["FIELD_ELEMENTS_PER_BLOB"] // _values["FIELD_ELEMENTS_PER_CELL"]

UINT64_MAX = 2**64 - 1
FAR_FUTURE_EPOCH = UINT64_MAX

# (file, declaration, field, value): each value above, where EthLib sets it. A
# field of `None` is the declaration's own value (`def NAME : TYPE := VALUE`).
# A `minimal` declaration that does not set a field takes `mainnet`'s, when it
# is `{ mainnet with ... }`.
PINNED_CONSTANTS = [
    ("EthLib/Consensus/Config.lean", config, field, value)
    for config in ("mainnet", "minimal")
    for field, value in (
        ("NUMBER_OF_CUSTODY_GROUPS", NUMBER_OF_CUSTODY_GROUPS),
        ("SAMPLES_PER_SLOT", SAMPLES_PER_SLOT),
    )
] + [
    ("EthLib/Consensus/Preset.lean", preset, field, value)
    for preset, values in PRESETS.items()
    for field, value in values.items()
    if field != "NUMBER_OF_COLUMNS"
] + [
    ("EthLib/Consensus/Constants.lean", "FAR_FUTURE_EPOCH", None, FAR_FUTURE_EPOCH),
]

# ---------------------------------------------------------------------------
# The transliteration: one Python function per Lean declaration in `PORTED`.
# ---------------------------------------------------------------------------


class CustodyError(Exception):
    """`CustodyError`: `too_many_groups`, `group_out_of_range` or `out_of_fuel`."""


# Exports/Custody.lean#custodyFuel: the steps the exports let the search take.
CUSTODY_FUEL = 2**16


def first_uint64(digest: bytes) -> int:
    """Custody.lean#firstUInt64: the first eight bytes, least significant first."""
    return int.from_bytes(digest[:8], "little")


def group_of_id(node_id: int) -> int:
    """Custody.lean#groupOfId: SHA-256 of the id's 32 bytes, least significant first."""
    little_endian = node_id.to_bytes(32, "big")[::-1]
    return first_uint64(hashlib.sha256(little_endian).digest()) % NUMBER_OF_CUSTODY_GROUPS


def collect_groups(count: int, fuel: int, node_id: int, groups: list) -> list:
    """Custody.lean#collectGroups, its recursion unrolled into a loop."""
    while True:
        if count <= len(groups):
            return groups
        if fuel == 0:
            raise CustodyError("out_of_fuel")
        fuel -= 1
        group = group_of_id(node_id)
        node_id = (node_id + 1) % 2**256
        if group not in groups:
            groups = groups + [group]


def get_custody_groups(node_id: int, count: int, fuel: int = CUSTODY_FUEL) -> list:
    """Custody.lean#getCustodyGroups."""
    if NUMBER_OF_CUSTODY_GROUPS < count:
        raise CustodyError("too_many_groups")
    if count == NUMBER_OF_CUSTODY_GROUPS:
        return list(range(NUMBER_OF_CUSTODY_GROUPS))
    return sorted(collect_groups(count, fuel, node_id, []))


def compute_columns_for_custody_group(preset: str, group: int) -> list:
    """Custody.lean#computeColumnsForCustodyGroup."""
    groups = NUMBER_OF_CUSTODY_GROUPS
    if group < groups:
        per_group = PRESETS[preset]["NUMBER_OF_COLUMNS"] // groups
        return [(groups * i + group) % 2**64 for i in range(per_group)]
    raise CustodyError("group_out_of_range")


def get_custody_columns(preset: str, node_id: int, count: int, fuel: int = CUSTODY_FUEL) -> list:
    """CustodyColumns.lean#getCustodyColumns: group after group."""
    groups = get_custody_groups(node_id, count, fuel)
    return [column for group in groups for column in compute_columns_for_custody_group(preset, group)]


def sampling_size(custody_group_count: int) -> int:
    """Sampling.lean#samplingSize."""
    return max(SAMPLES_PER_SLOT, custody_group_count)


def get_sampling_columns(preset: str, node_id: int, custody_group_count: int) -> list:
    """Sampling.lean#getSamplingColumns."""
    return get_custody_columns(preset, node_id, sampling_size(custody_group_count))


def may_disconnect(local: tuple, remote: tuple, local_nfd, remote_nfd, epoch: int) -> bool:
    """Enr.lean#mayDisconnect. An `EnrForkId` is (digest, next version, next epoch)."""
    if local[0] != remote[0]:
        return True
    if local == remote and local_nfd == remote_nfd:
        return False
    return min(local[2], remote[2]) <= epoch


# The consensus forks whose epochs a configuration sets, in the order of
# Base/Fork.lean#Fork (capella is EthLib's shapella, deneb dencun, electra
# pectra, fulu fusaka and gloas glamsterdam).
SCHEDULED_FORKS = ("altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas")


def consensus_fork_at_epoch(forks: dict, epoch: int) -> str:
    """ForkSchedule.lean#consensusForkAtEpoch: from the latest fork down, the
    first whose epoch is at most the epoch, an unscheduled fork's
    FAR_FUTURE_EPOCH included."""
    for fork in reversed(SCHEDULED_FORKS):
        if forks[fork] <= epoch:
            return fork
    return "phase0"


def compute_fork_version(forks: dict, epoch: int) -> str:
    """ForkSchedule.lean#computeForkVersion: the version of the consensus fork
    at the epoch (#forkVersion, through #Fork.consensus, which keeps each fork
    #consensusForkAtEpoch can give as it is), named here by that fork."""
    return consensus_fork_at_epoch(forks, epoch)


def digest_epochs(forks: dict, blobs: list) -> list:
    """ForkDigest.lean#digestEpochs: epoch 0, every fork epoch, and the blob
    schedule epochs from Fulu's on, sorted, each once."""
    epochs = [0] + [forks[fork] for fork in SCHEDULED_FORKS]
    epochs += [epoch for epoch in blobs if forks["fulu"] <= epoch]
    return sorted(set(epochs))


def next_digest_epoch(forks: dict, blobs: list, epoch: int):
    """Enr.lean#nextDigestEpoch: the first digest epoch after the epoch, none
    when it is FAR_FUTURE_EPOCH or there is none."""
    later = [candidate for candidate in digest_epochs(forks, blobs) if epoch < candidate]
    if not later or later[0] == FAR_FUTURE_EPOCH:
        return None
    return later[0]


def enr_fork_id(forks: dict, blobs: list, epoch: int) -> tuple:
    """Enr.lean#enrForkId: (the fork whose version is next, the next epoch)."""
    following = next_digest_epoch(forks, blobs, epoch)
    if following is not None:
        return compute_fork_version(forks, following), following
    return compute_fork_version(forks, epoch), FAR_FUTURE_EPOCH


def writes_fulu_entries(forks: dict, epoch: int) -> bool:
    """Enr.lean#writesFuluEntries: Fulu has an epoch, or the epoch is from Fulu on."""
    fork = consensus_fork_at_epoch(forks, epoch)
    from_fulu = fork in SCHEDULED_FORKS and SCHEDULED_FORKS.index(fork) >= SCHEDULED_FORKS.index("fulu")
    return forks["fulu"] != FAR_FUTURE_EPOCH or from_fulu


def nfd_entry(forks: dict, blobs: list, epoch: int) -> str:
    """The `nfd` a record carries at the epoch (Enr.lean#consensusPairs writes it
    when #writesFuluEntries): `none`, `zero` (#nextForkDigest with no next
    fork), or `at:<e>`, the fork digest of the next digest epoch `e`."""
    if not writes_fulu_entries(forks, epoch):
        return "none"
    following = next_digest_epoch(forks, blobs, epoch)
    return "zero" if following is None else f"at:{following}"


def sync_committee_period_at_slot(preset: str, slot: int) -> int:
    """Time.lean#computeSyncCommitteePeriodAtSlot, through computeEpochAtSlot and
    computeSyncCommitteePeriod."""
    epoch = slot // PRESETS[preset]["SLOTS_PER_EPOCH"]
    return epoch // PRESETS[preset]["EPOCHS_PER_SYNC_COMMITTEE_PERIOD"]


def is_better_update(preset: str, new: dict, old: dict) -> bool:
    """Sync.lean#isBetterUpdate, over what it reads of each update: `participants`
    (its signers), `sync` (isSyncCommitteeUpdate), `finality` (isFinalityUpdate),
    and the `attested`, `finalized` and `signature` slots."""
    max_active = PRESETS[preset]["SYNC_COMMITTEE_SIZE"]
    new_active, old_active = new["participants"], old["participants"]
    new_supermajority = new_active * 3 >= max_active * 2
    old_supermajority = old_active * 3 >= max_active * 2
    if new_supermajority != old_supermajority:
        return new_supermajority
    if not new_supermajority and new_active != old_active:
        return new_active > old_active

    def period(slot):
        return sync_committee_period_at_slot(preset, slot)

    def relevant(update):
        return update["sync"] and period(update["attested"]) == period(update["signature"])

    if relevant(new) != relevant(old):
        return relevant(new)
    new_finality = new["finality"]
    if new_finality != old["finality"]:
        return new_finality
    if new_finality:

        def committee_finality(update):
            return period(update["finalized"]) == period(update["attested"])

        if committee_finality(new) != committee_finality(old):
            return committee_finality(new)
    if new_active != old_active:
        return new_active > old_active
    if new["attested"] != old["attested"]:
        return new["attested"] < old["attested"]
    return new["signature"] < old["signature"]


# Base/Fork.lean#Fork, in its order, for the light client forks: ethlambda's
# fork names to EthLib's constructors.
FORKS = {
    "altair": 0,
    "bellatrix": 1,
    "capella": 2,  # shapella
    "deneb": 3,  # dencun
    "electra": 4,  # pectra
    "fulu": 5,  # fusaka
    "gloas": 6,  # glamsterdam
}


def state_gindices(fork: str) -> tuple:
    """Containers.lean#finalizedRootGindex, #currentSyncCommitteeGindex and
    #nextSyncCommitteeGindex, in that order."""
    if FORKS[fork] >= FORKS["gloas"]:
        return 735, 2945, 2946
    if FORKS[fork] >= FORKS["electra"]:
        return 169, 86, 87
    return 105, 54, 55


# Containers.lean's execution constants.
GINDEX_CONSTANTS = {
    "EXECUTION_PAYLOAD_GINDEX": 25,
    "EXECUTION_BLOCK_HASH_GINDEX": 412,
    "EXECUTION_BLOCK_HASH_GINDEX_DENEB": 812,
    "EXECUTION_BLOCK_HASH_GINDEX_GLOAS": 2856,
}

# ---------------------------------------------------------------------------
# Why ethlambda may answer otherwise than EthLib: every reason a row may name,
# with the inputs it covers. `ethlib_vectors.txt` describes each.
# ---------------------------------------------------------------------------

# `may_disconnect` rows: EthLib's mayDisconnect is a permission, and ethlambda
# declines it.
REFINEMENTS = {
    # The peer is on another digest than this node's, the one it admits beside
    # its own. phase0's discovery rule that clients SHOULD connect to peers
    # whose fork entries match their own is a recommendation, which ethlambda
    # departs from around a fork boundary.
    "also_admitted": lambda fields: (
        fields["also_admitted"] != "none"
        and fork_id(fields["remote"])[0] != fork_id(fields["local"])[0]
        and fork_id(fields["remote"])[0] == digest_or_none(fields["also_admitted"])
    ),
    # Both sides are on one digest, their next entries differ (which is all
    # that makes mayDisconnect allow it), and neither has a fork ahead. Fulu's
    # `nfd` rule forbids a disconnection before the fork boundary and allows
    # one at or after it; there is no boundary to reach.
    "no_fork_ahead": lambda fields: (
        fork_id(fields["local"])[0] == fork_id(fields["remote"])[0]
        and (
            fork_id(fields["local"]) != fork_id(fields["remote"])
            or digest_or_none(fields["local_nfd"]) != digest_or_none(fields["remote_nfd"])
        )
        and fork_id(fields["local"])[2] == FAR_FUTURE_EPOCH
        and fork_id(fields["remote"])[2] == FAR_FUTURE_EPOCH
    ),
}

# The `ethlambda_<field>` answers a row of each component may give (VECTOR_SCHEMA
# below lists them as its fields); any other `ethlambda_` field is refused,
# never ignored.
ETHLAMBDA_ANSWERS = {"enr_fork_id": ("next_fork", "nfd")}

# `enr_fork_id` rows: ethlambda writes another entry. Each reason covers some
# inputs, and the `ethlambda_<field>` answers it may give.
DIVERGENCES = {
    # The epoch is 2^64 - 1, which no clock reaches.
    "unreachable_epoch": (
        ("next_fork", "nfd"),
        lambda forks, epoch: epoch == UINT64_MAX,
    ),
    # Fulu is unscheduled and Gloas is not: a schedule out of fork order.
    # Fulu's p2p-interface.md makes `nfd` mandatory once FULU_FORK_EPOCH is
    # assigned, and forbids it nowhere earlier, so writing it (EthLib) and
    # leaving it out (ethlambda) both conform: an implementation difference.
    "fulu_unscheduled": (
        ("nfd",),
        lambda forks, epoch: forks["fulu"] == FAR_FUTURE_EPOCH and forks["gloas"] != FAR_FUTURE_EPOCH,
    ),
}


def refinement_problems(fields: dict) -> list:
    """What is wrong with a `may_disconnect` row's `refinement=`, if it has one:
    a reason not in REFINEMENTS, or one the row's inputs do not fit."""
    reason = fields.get("refinement")
    if reason is None:
        return []
    covers = REFINEMENTS.get(reason)
    if covers is None:
        return [f"`refinement={reason}` is no reason this file knows ({', '.join(REFINEMENTS)})"]
    if not covers(fields):
        return [f"`refinement={reason}` does not fit the row's inputs"]
    return []


def divergence_problems(fields: dict, forks: dict, epoch: int) -> list:
    """What is wrong with an `enr_fork_id` row's `divergence=` and
    `ethlambda_<field>` answers: one without the other, an answer that repeats
    EthLib's, a reason not in DIVERGENCES, one the row's inputs do not fit, or
    an answer in a field the reason does not cover."""
    problems = []
    overridden = [key for key in ETHLAMBDA_ANSWERS["enr_fork_id"] if f"ethlambda_{key}" in fields]
    reason = fields.get("divergence")
    if bool(overridden) != (reason is not None):
        problems.append("an `ethlambda_` answer and a `divergence=` come together, or not at all")
    for key in overridden:
        if fields[f"ethlambda_{key}"] == fields[key]:
            problems.append(f"`ethlambda_{key}` repeats EthLib's answer `{fields[key]}`")
    if reason is None:
        return problems
    if reason not in DIVERGENCES:
        return problems + [f"`divergence={reason}` is no reason this file knows ({', '.join(DIVERGENCES)})"]
    may_differ, covers = DIVERGENCES[reason]
    if not covers(forks, epoch):
        problems.append(f"`divergence={reason}` does not fit the row's inputs")
    for key in overridden:
        if key not in may_differ:
            problems.append(f"`divergence={reason}` covers no other `{key}`")
    return problems


# ---------------------------------------------------------------------------
# The vectors file.
# ---------------------------------------------------------------------------


def vector_lines(text: str) -> list:
    """The lines of the vectors file, as `ethlib_vectors.rs` reads them: a
    line ends at `\\n`, a `\\r` before it dropped. Any other control
    character (`\\v`, `\\f`, a lone `\\r`, `\\x85`, ...) is a ValueError,
    since Python and Rust split and trim at different ones."""
    for offset, char in enumerate(text):
        if unicodedata.category(char) == "Cc" and char not in "\t\n" and not text.startswith("\r\n", offset):
            raise ValueError(f"holds {char!r} at offset {offset}: a control character other than a tab or a line break")
    lines = text.split("\n")
    # A break at the end ends the last line rather than starting an empty one.
    if lines[-1] == "":
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


def read_vectors() -> list:
    """Every vector as (line number, component, fields). Lines are read as
    vector_lines reads them, and a line's words are separated by spaces and
    tabs alone, as in `ethlib_vectors.rs`. A field that is not `key=value`,
    or one given twice on a line, ends the run: the line cannot be read as
    the row its author meant."""
    vectors = []
    try:
        # Decoded from bytes: `read_text` would translate a lone `\r` to
        # `\n` before vector_lines could refuse it.
        lines = vector_lines(VECTORS.read_bytes().decode("utf-8"))
    except ValueError as error:
        raise SystemExit(f"{VECTORS}: {error}") from None
    for number, line in enumerate(lines, start=1):
        line = line.strip(" \t")
        if not line or line.startswith("#"):
            continue
        component, *pairs = re.split(r"[ \t]+", line)
        fields = {}
        for pair in pairs:
            key, separator, value = pair.partition("=")
            if not separator or key in fields:
                raise SystemExit(f"{VECTORS}:{number}: malformed or repeated field `{pair}`")
            fields[key] = value
        vectors.append((number, component, fields))
    return vectors


# A u64 as the file writes one: decimal digits, no sign, no `_`, and no
# leading zero, so each number has one spelling.
DECIMAL = re.compile(r"0|[1-9][0-9]*")


def u64_value(text: str) -> int:
    """`text` as a u64, or a ValueError."""
    if not DECIMAL.fullmatch(text) or int(text) > UINT64_MAX:
        raise ValueError(f"`{text}` is not a u64 written in decimal")
    return int(text)


def hex_value(text: str, size: int) -> bytes:
    """`0x` and exactly `size` bytes of hex digits, or a ValueError."""
    if not re.fullmatch(rf"0x[0-9a-fA-F]{{{2 * size}}}", text):
        raise ValueError(f"`{text}` is not {size} bytes written as 0x hex")
    return bytes.fromhex(text[2:])


def number_list(text: str) -> list:
    """`-` for none, else u64s separated by single commas."""
    return [] if text == "-" else [u64_value(item) for item in text.split(",")]


def boolean(text: str) -> bool:
    if text not in ("true", "false"):
        raise ValueError(f"`{text}` is not true or false")
    return text == "true"


def fork_id(text: str) -> tuple:
    """`<digest>/<next version>/<next epoch>`: two 4-byte hex values and a u64."""
    parts = text.split("/")
    if len(parts) != 3:
        raise ValueError(f"`{text}` is not digest/version/epoch")
    return hex_value(parts[0], 4), hex_value(parts[1], 4), u64_value(parts[2])


def digest_or_none(text: str):
    return None if text == "none" else hex_value(text, 4)


def update_side(text: str) -> dict:
    """`<participants>/<sync>/<finality>/<attested>/<finalized>/<signature>`."""
    parts = text.split("/")
    if len(parts) != 6:
        raise ValueError(f"`{text}` is not six fields")
    participants, sync, finality, attested, finalized, signature = parts
    return {
        "participants": u64_value(participants),
        "sync": boolean(sync),
        "finality": boolean(finality),
        "attested": u64_value(attested),
        "finalized": u64_value(finalized),
        "signature": u64_value(signature),
    }


def update_facts(fields: dict, side: str) -> dict:
    return update_side(fields[side])


def one_of(*allowed: str):
    """A validator that accepts exactly the words `allowed`."""

    def check(text: str) -> str:
        if text not in allowed:
            raise ValueError(f"`{text}` is none of {', '.join(allowed)}")
        return text

    return check


def fork_epochs(text: str) -> list:
    """The seven fork epochs of SCHEDULED_FORKS."""
    epochs = number_list(text)
    if len(epochs) != len(SCHEDULED_FORKS):
        raise ValueError(f"`{text}` is not {len(SCHEDULED_FORKS)} epochs")
    return epochs


def nfd_value(text: str) -> str:
    """`none`, `zero` or `at:<epoch>`."""
    if text not in ("none", "zero"):
        epoch = text.removeprefix("at:")
        if epoch == text:
            raise ValueError(f"`{text}` is none of none, zero or at:<epoch>")
        u64_value(epoch)
    return text


def word(text: str) -> str:
    """A name: anything but nothing. What it may be is checked where it is read."""
    if not text:
        raise ValueError("an empty value")
    return text


CUSTODY_ERRORS = ("too_many_groups", "group_out_of_range")

# Every field a vector of each component may give: its validator, and whether
# the field is required. Any other field, and any other component, is refused.
# A row's reasons (`refinement`, `divergence`) are checked against REFINEMENTS
# and DIVERGENCES where the row is evaluated.
VECTOR_SCHEMA = {
    "custody_groups": {
        "node_id": (lambda text: hex_value(text, 32), True),
        "count": (u64_value, True),
        "groups": (number_list, False),
        "error": (one_of(*CUSTODY_ERRORS), False),
        "case": (word, False),
    },
    "custody_columns": {
        "group": (u64_value, True),
        "columns": (number_list, False),
        "error": (one_of(*CUSTODY_ERRORS), False),
        "case": (word, False),
    },
    "sampling": {
        "node_id": (lambda text: hex_value(text, 32), True),
        "count": (u64_value, True),
        "size": (u64_value, False),
        "columns": (number_list, False),
        "error": (one_of(*CUSTODY_ERRORS), False),
        "case": (word, False),
    },
    "update_ranking": {
        "preset": (lambda text: one_of(*PRESETS)(text), True),
        "new": (update_side, True),
        "old": (update_side, True),
        "better": (boolean, True),
        "case": (word, False),
    },
    "state_gindices": {
        "fork": (lambda text: one_of(*FORKS)(text), True),
        "finalized_root": (u64_value, True),
        "current_sync_committee": (u64_value, True),
        "next_sync_committee": (u64_value, True),
        "case": (word, False),
    },
    "gindex_constant": {
        "name": (lambda text: one_of(*GINDEX_CONSTANTS)(text), True),
        "value": (u64_value, True),
        "case": (word, False),
    },
    "may_disconnect": {
        "local": (fork_id, True),
        "local_nfd": (digest_or_none, True),
        "remote": (fork_id, True),
        "remote_nfd": (digest_or_none, True),
        "epoch": (u64_value, True),
        "also_admitted": (digest_or_none, True),
        "ethlib": (boolean, True),
        "ethlambda": (boolean, True),
        "refinement": (word, False),
        "case": (word, False),
    },
    "enr_fork_id": {
        "forks": (fork_epochs, True),
        "blobs": (number_list, True),
        "epoch": (u64_value, True),
        "next_fork": (lambda text: one_of("phase0", *SCHEDULED_FORKS)(text), True),
        "next_epoch": (u64_value, True),
        "nfd": (nfd_value, True),
        "ethlambda_next_fork": (lambda text: one_of("phase0", *SCHEDULED_FORKS)(text), False),
        "ethlambda_nfd": (nfd_value, False),
        "divergence": (word, False),
        "case": (word, False),
    },
}

# The answers a vector of the component gives exactly one of, whole: the
# value, or the error EthLib answers with.
ANSWER_ALTERNATIVES = {
    "custody_groups": ({"groups"}, {"error"}),
    "custody_columns": ({"columns"}, {"error"}),
    "sampling": ({"size", "columns"}, {"error"}),
}


def schema_problems(component: str, fields: dict) -> list:
    """What is wrong with a row before it is evaluated: an unknown component, a
    field its component does not define or one it requires and lacks, not
    exactly one whole answer, a value its field's validator refuses, or an
    update with more participants than its preset's sync committee seats."""
    schema = VECTOR_SCHEMA.get(component)
    if schema is None:
        return [f"unknown component `{component}`"]
    problems = []
    for key in fields:
        if key in schema:
            continue
        what = "answer" if key.startswith("ethlambda_") else "field"
        problems.append(f"`{key}` is no {what} the file defines for `{component}`")
    problems += [f"no `{key}`" for key, (_, required) in schema.items() if required and key not in fields]
    alternatives = ANSWER_ALTERNATIVES.get(component, ())
    given = [answer for answer in alternatives if answer & fields.keys()]
    if alternatives and (len(given) != 1 or not given[0] <= fields.keys()):
        spelled = " or ".join("+".join(sorted(answer)) for answer in alternatives)
        problems.append(f"gives not exactly one whole answer of {spelled}")
    for key, value in fields.items():
        if key in schema:
            try:
                schema[key][0](value)
            except ValueError as error:
                problems.append(f"`{key}`: {error}")
    if component == "update_ranking" and not problems:
        seats = PRESETS[fields["preset"]]["SYNC_COMMITTEE_SIZE"]
        for side in ("new", "old"):
            participants = update_facts(fields, side)["participants"]
            if participants > seats:
                problems.append(
                    f"`{side}` has {participants} participants, more than a {fields['preset']} "
                    f"sync committee's {seats} seats"
                )
    return problems


# Every component the file has to hold, each with a vector at least.
EXPECTED_COMPONENTS = (
    "custody_groups",
    "custody_columns",
    "sampling",
    "update_ranking",
    "state_gindices",
    "gindex_constant",
    "may_disconnect",
    "enr_fork_id",
)


def coverage_problems(vectors: list) -> list:
    """What the file fails to cover: a component with no vector, a light
    client fork without its state gindices (or with two rows), an execution
    gindex constant without its row (or with two), a preset without update
    ranking vectors, or a consensus-specs case pinned twice (the anchor check
    could then hold only one of the two to EthLib's case)."""
    rows = collections.defaultdict(list)
    for _, component, fields in vectors:
        rows[component].append(fields)
    problems = [f"no `{component}` vector" for component in EXPECTED_COMPONENTS if not rows[component]]
    for component, key, expected in (
        ("state_gindices", "fork", FORKS),
        ("gindex_constant", "name", GINDEX_CONSTANTS),
    ):
        named = collections.Counter(fields.get(key) for fields in rows[component])
        if named != collections.Counter(list(expected)):
            problems.append(f"`{component}` names {dict(named)}, not each of {', '.join(expected)} once")
    for preset in PRESETS:
        if not any(fields.get("preset") == preset for fields in rows["update_ranking"]):
            problems.append(f"no {preset} `update_ranking` vector")
    cases = collections.Counter(
        fields["case"]
        for _, _, fields in vectors
        if fields.get("case", "").startswith("consensus-specs/")
    )
    problems += [f"`case={case}` is pinned {count} times" for case, count in sorted(cases.items()) if count > 1]
    return problems


def custody_answer(compute) -> str:
    """What a custody vector records: the numbers, or `error=<kind>`."""
    try:
        return ",".join(str(value) for value in compute()) or "-"
    except CustodyError as error:
        return f"error={error}"


def recorded_custody(fields: dict, key: str) -> str:
    return f"error={fields['error']}" if "error" in fields else fields[key]


def check_vector(component: str, fields: dict) -> list:
    """What is wrong with one vector: against the file's schema first, then as
    EthLib's definitions read it."""
    problems = schema_problems(component, fields)
    if problems:
        return problems
    if component == "custody_groups":
        node_id, count = int.from_bytes(hex_value(fields["node_id"], 32), "big"), u64_value(fields["count"])
        got = custody_answer(lambda: get_custody_groups(node_id, count))
        if got != recorded_custody(fields, "groups"):
            problems.append(f"getCustodyGroups gives {got}")
    elif component == "custody_columns":
        group = u64_value(fields["group"])
        for preset in PRESETS:
            got = custody_answer(lambda: compute_columns_for_custody_group(preset, group))
            if got != recorded_custody(fields, "columns"):
                problems.append(f"computeColumnsForCustodyGroup ({preset}) gives {got}")
    elif component == "sampling":
        node_id, count = int.from_bytes(hex_value(fields["node_id"], 32), "big"), u64_value(fields["count"])
        if "error" not in fields and sampling_size(count) != u64_value(fields["size"]):
            problems.append(f"samplingSize gives {sampling_size(count)}")
        for preset in PRESETS:
            got = custody_answer(lambda: get_sampling_columns(preset, node_id, count))
            if got != recorded_custody(fields, "columns"):
                problems.append(f"getSamplingColumns ({preset}) gives {got}")
    elif component == "update_ranking":
        preset = fields["preset"]
        got = is_better_update(preset, update_facts(fields, "new"), update_facts(fields, "old"))
        if got != boolean(fields["better"]):
            problems.append(f"isBetterUpdate gives {str(got).lower()}")
    elif component == "state_gindices":
        got = state_gindices(fields["fork"])
        recorded = (
            u64_value(fields["finalized_root"]),
            u64_value(fields["current_sync_committee"]),
            u64_value(fields["next_sync_committee"]),
        )
        if got != recorded:
            problems.append(f"the state gindices are {got}")
    elif component == "gindex_constant":
        got = GINDEX_CONSTANTS[fields["name"]]
        if got != u64_value(fields["value"]):
            problems.append(f"{fields['name']} is {got}")
    elif component == "may_disconnect":
        got = may_disconnect(
            fork_id(fields["local"]),
            fork_id(fields["remote"]),
            digest_or_none(fields["local_nfd"]),
            digest_or_none(fields["remote_nfd"]),
            u64_value(fields["epoch"]),
        )
        ethlib, ethlambda = boolean(fields["ethlib"]), boolean(fields["ethlambda"])
        if got != ethlib:
            problems.append(f"mayDisconnect gives {str(got).lower()}")
        # mayDisconnect is a permission: ethlambda may keep a peer EthLib lets
        # it drop, never the reverse, and every such row names a reason
        # (REFINEMENTS) that fits it.
        if ethlambda and not ethlib:
            problems.append("ethlambda drops a peer EthLib says it must keep")
        if ethlambda != ethlib and "refinement" not in fields:
            problems.append("ethlambda and EthLib differ with no `refinement=` naming why")
        if ethlambda == ethlib and "refinement" in fields:
            problems.append("a `refinement=` on a row where the two agree")
        problems += refinement_problems(fields)
    elif component == "enr_fork_id":
        forks = dict(zip(SCHEDULED_FORKS, fork_epochs(fields["forks"]), strict=True))
        blobs, epoch = number_list(fields["blobs"]), u64_value(fields["epoch"])
        next_fork, next_epoch = enr_fork_id(forks, blobs, epoch)
        if (next_fork, next_epoch) != (fields["next_fork"], u64_value(fields["next_epoch"])):
            problems.append(f"enrForkId gives next fork {next_fork} at {next_epoch}")
        nfd = nfd_entry(forks, blobs, epoch)
        if nfd != fields["nfd"]:
            problems.append(f"the record's nfd is {nfd}")
        # ethlambda's answer differs only where a row names a reason
        # (DIVERGENCES) that fits it, and then really differs.
        problems += divergence_problems(fields, forks, epoch)
    return problems


# ---------------------------------------------------------------------------
# Lean source, read as text for the fingerprints and pinned values. Nothing
# here elaborates Lean.
# ---------------------------------------------------------------------------

LEAN_MODIFIERS = {
    "private", "protected", "public", "noncomputable", "partial", "unsafe", "nonrec", "scoped",
    "local", "meta",
}
LEAN_DECLARATION_KEYWORDS = {
    "def", "theorem", "lemma", "abbrev", "structure", "inductive", "class", "instance", "axiom",
    "opaque",
}
# Commands that may prefix the next one with `in` (`set_option ... in`,
# `open ... in`): the command after `in`, on the same line or the next, keeps
# the modifiers and attributes it is written with.
LEAN_IN_PREFIXES = {"set_option", "open", "attribute", "variable", "omit", "include"}
# The commands a line in column 0 may start (with LEAN_MODIFIERS, an attribute
# list `@[`, a `#` command such as `#eval`, and `deriving instance`). Code in
# column 0 that starts none of them continues a declaration (`termination_by`,
# `where`, a column-0 `deriving` clause, `|> f`, `+ 1`), so a declaration that
# meets one is refused rather than cut short there.
LEAN_COMMANDS = LEAN_DECLARATION_KEYWORDS | LEAN_IN_PREFIXES | {
    "example", "namespace", "section", "mutual", "end", "universe", "import", "export", "macro",
    "macro_rules", "syntax", "elab", "elab_rules", "notation", "infix", "infixl", "infixr",
    "prefix", "postfix", "declare_syntax_cat", "initialize", "builtin_initialize",
    "register_option", "module",
}


# Lean 4.36's `isLetterLike` and `isSubScriptAlnum` (`Init/Meta/Defs.lean`)
# as inclusive code point ranges: Greek but `λ`, `Π` and `Σ`, Coptic,
# polytonic Greek, the Letterlike Symbols block (`ℕ`, `ℓ`, `℘`), the script,
# double-struck and Fraktur Latin letters, Latin-1 letters but `×` and `÷`,
# Latin Extended-A; and the subscript digits and letters. LEAN_LETTER_LIKE and
# LEAN_SUBSCRIPT_ALNUM in `soundness/src/lib.rs` are the same ranges.
LEAN_LETTER_LIKE = (
    (0x3B1, 0x3BA), (0x3BC, 0x3C9), (0x391, 0x39F), (0x3A1, 0x3A2), (0x3A4, 0x3A9),
    (0x3CA, 0x3FB), (0x1F00, 0x1FFE), (0x2100, 0x214F), (0x1D49C, 0x1D59F),
    (0xC0, 0xD6), (0xD8, 0xF6), (0xF8, 0xFF), (0x100, 0x17F),
)
LEAN_SUBSCRIPT_ALNUM = ((0x2080, 0x2089), (0x2090, 0x209C), (0x1D62, 0x1D6A), (0x2C7C, 0x2C7C))


def in_ranges(char: str, ranges: tuple) -> bool:
    return any(low <= ord(char) <= high for low, high in ranges)


def is_lean_ident_first(char: str) -> bool:
    """Lean's `isIdFirst`: whether an identifier can start with `char`. Only
    ASCII letters count among the letters, beside `_` and LEAN_LETTER_LIKE."""
    return ("a" <= char <= "z") or ("A" <= char <= "Z") or char == "_" or in_ranges(char, LEAN_LETTER_LIKE)


def is_lean_ident_char(char: str) -> bool:
    """Lean's `isIdRest`: whether `char` can continue an identifier, which
    adds ASCII digits, `'`, `!`, `?` and LEAN_SUBSCRIPT_ALNUM to
    is_lean_ident_first."""
    return (
        is_lean_ident_first(char)
        or "0" <= char <= "9"
        or char in "'!?"
        or in_ranges(char, LEAN_SUBSCRIPT_ALNUM)
    )


def class_ranges(ranges: tuple) -> str:
    return "".join(f"{chr(low)}-{chr(high)}" for low, high in ranges)


# For regular expressions, inside `[...]`: an is_lean_ident_first character,
# and an is_lean_ident_char one other than `'`, `!` and `?` (which a pattern
# lists itself where it means them). Python's `\w` takes every Unicode letter
# and digit, which Lean's identifiers do not.
LEAN_IDENT_FIRST_CLASS = "A-Za-z_" + class_ranges(LEAN_LETTER_LIKE)
LEAN_WORD_CLASS = "A-Za-z0-9_" + class_ranges(LEAN_LETTER_LIKE + LEAN_SUBSCRIPT_ALNUM)


def inside_identifier(source: str, end: int, start: int = 0) -> bool:
    """Whether the code from `start` to `end` in `source` ends inside an
    identifier, so that an identifier character at `end` continues it. Lean
    starts an identifier only at an is_lean_ident_first character, so the run
    of identifier characters before `end` has to hold one: after a digit, `!`,
    `?`, `'` or a subscript alone (`!` in `!s!"..."`), the next character
    starts a token of its own."""
    while end > start and is_lean_ident_char(source[end - 1]):
        end -= 1
        if is_lean_ident_first(source[end]):
            return True
    return False


def ends_with_word(source: str, end: int, word: str, start: int = 0) -> bool:
    """Whether the code from `start` to `end` in `source` ends with `word` as
    a whole word: not the end of a longer identifier (`xs!`, `℘dbg_trace`) nor a field or a
    qualified name (`a.s!`, `Lean.throwError`). Lean reads a run of dots as
    `...` tokens first, then `..`, then `.`, so only a run that leaves one dot
    over makes `word` a field: `a..s!` and `a...s!` are ranges, `a....s!` is
    `a ... .s!`."""
    if not source.endswith(word, start, end):
        return False
    before = source[start : end - len(word)]
    dots = len(before) - len(before.rstrip("."))
    return dots % 3 != 1 and not inside_identifier(before, len(before))


# The prefixes whose string right after them Lean 4.36 reads as an
# interpolated one (`interpolatedStr`) and code_only follows. `panic!` takes a
# term, so `panic! "{x}"` is a plain string, and so are the messages of
# `logInfo`, `logWarning` and `logError`, which are functions; reading one as
# interpolated would take a plain `"{"` for an interpolation's start and hide
# the code after it. INTERPOLATING_PREFIXES in `soundness/src/lib.rs` lists
# the same words.
INTERPOLATING_PREFIXES = ("s!", "m!", "f!")
# Every other keyword or macro Lean 4.36, its `Lean` library and Lake read an
# interpolated string after (`grep -rn interpolatedStr` over the toolchain's
# `src/lean`), plus `logNamedInfo`, which 4.36 does not define, refused all
# the same: code_only does not follow them, so unsupported_syntax refuses a
# file that uses one as a whole identifier. UNSUPPORTED_WORDS in
# `soundness/src/lib.rs` is the same list.
UNSUPPORTED_WORDS = (
    "dbg_trace", "println!", "throwError", "throwErrorAt", "throwNamedError", "throwNamedErrorAt",
    "logNamedInfo", "logNamedError", "logNamedErrorAt", "logNamedWarning", "logNamedWarningAt",
    "reportIssue!", "reportDbgIssue!", "reportEMatchIssue!", "v!",
)
# The interpolating forms that are one Lean token with their `[`: a whole
# identifier glued to it, so `trace [x] "{"`, `trace` applied to a list and a
# plain string, is none. UNSUPPORTED_BRACKETED in `soundness/src/lib.rs` is the
# same list.
UNSUPPORTED_BRACKETED = ("trace[", "Macro.trace[", "trace_goal[")
# What unsupported_syntax reports for a line holding a `«` or `»`.
ESCAPED_IDENTIFIER = "«...»"
# The comment and literal openers unsupported_syntax refuses right after a
# character that may be of the same token (`//-1`, `x--y`, `xs[i]'h'`):
# anything but whitespace, a comment or a literal. GLUED_OPENERS in
# `soundness/src/lib.rs` is the same list.
GLUED_OPENERS = ("--", "/-", "'", 'r"')
# What unsupported_syntax reports for a number with a name glued to it, or with
# an exponent right after its point (EXPONENT).
GLUED_NUMBER = "0x1name"
# What unsupported_syntax reports for an interpolating form right after a
# number's point (after_number_point).
INTERPOLATING_AFTER_NUMBER = "1.s!"
# What unsupported_syntax reports for a doc comment (`/--` or `/-!`) whose text
# starts with `--` or `/-`, whitespace before it or not. The opener is a token
# to Lean. Up to 4.35 Lean skips the whitespace after it, comments included,
# before it reads the text, so the `/-` of `/-- -- /-` opens nothing and the
# next `-/` ends the doc comment; 4.36 reads that `/-` as a nested comment. A
# file whose comments may end in different places from one version to the next
# is refused.
COMMENT_IN_DOC_COMMENT = "/-- --"
# One, at its start. Any Unicode whitespace may lie between the opener and the
# marker, though Lean skips only ASCII whitespace: Python's `\s` but U+001C to
# U+001F, which are no whitespace to Unicode, nor to `soundness/src/lib.rs`.
DOC_COMMENT_COMMENT = re.compile(r"/-[-!][^\S\x1c-\x1f]*(?:--|/-)")
# The command after which Lean reads nothing more of the file, so that a
# declaration there is none. It is a token whatever is glued to it: `#exitx`
# and `(x)#exit` hold it too.
EXIT_COMMAND = "#exit"
# What unsupported_syntax reports for any other `#` right before a character an
# identifier can start with, but in a vector literal (`#v[1, 2]`), whose `#v[`
# is one token. Lean's `#` commands are tokens that end where they do whatever
# is glued to them, so `#eval1axiom` is `#eval`, `1` and `axiom`, and
# `#whereaxiom` is `#where` and `axiom`; and a `grind` anchor ends at its last
# hexadecimal digit, so `#ab12sorry` is `#ab12` and `sorry`.
NAME_AFTER_HASH = "#name"
# Either: a `#` and that character, the `e` of EXIT_COMMAND among them.
HASH_AND_NAME = re.compile(rf"#(?!v\[)[{LEAN_IDENT_FIRST_CLASS}]")
# The identifiers by which a Lean file takes a statement its kernel did not
# check: LEAN_FORBIDDEN_TOKENS in `soundness/src/lib.rs` is the same list and
# says what each is. `check-ethlib` looks for them in the files the manifest
# names, and forbidden_tokens in the ones this script reads, not all of which
# are among those.
FORBIDDEN_TOKENS = (
    "sorry", "sorryAx", "admit", "stop", "axiom", "native_decide", "native", "bv_decide", "bv_decide?",
    "bv_check", "ofReduceBool", "ofReduceNat", "trustCompiler", "skipKernelTC", "byAsSorry",
    "proofAsSorry", "terminalTacticsAsSorry",
)
IDENTIFIER_RUN = re.compile(rf"[{LEAN_WORD_CLASS}'!?]+")


def is_glued_number(run: str) -> bool:
    """Whether `run`, a whole run of identifier characters, is a number with
    more after it than its digits: Lean ends the number there and reads the
    rest as another token, so `0x1sorry` is `0x1` and `sorry`. Only decimal and
    `0x` numbers are read as numbers alone; `0b1`, `0o7` and `1e5` count as
    glued."""
    run = number_in(run)
    return run is not None and not re.fullmatch(r"0x[0-9a-fA-F_]*|[0-9_]+", run)


def number_in(run: str):
    """`run`, a whole run of identifier characters, from the digit Lean starts
    a number at, or None if it starts none: `1` in `!1`, and none in `x1`."""
    run = re.sub(rf"\A[^{LEAN_IDENT_FIRST_CLASS}0-9]+", "", run)
    return run if run[:1] in set("0123456789") else None


# How a run of identifier characters that is an exponent starts. After a
# number's point (after_number_point) it is one, and Lean ends the number at
# its last digit: `1.e5axiom` is `1.e5` and `axiom`. starts_with_exponent in
# `soundness/src/lib.rs` is the same.
EXPONENT = re.compile(r"[eE][0-9]")


def after_number_point(line: str, end: int) -> bool:
    """Whether `line` up to `end` ends with a number and one point, `1.`. Lean
    takes the point with the number, and an exponent after it too (EXPONENT),
    and refuses any other name right after the two, so a name there is no field
    as it is in `a.s!`. A field's index (`a.1.`) and a `0x` number, after which
    it is one, count as numbers too."""
    if not line.endswith(".", 0, end):
        return False
    start = end - 1
    while start > 0 and is_lean_ident_char(line[start - 1]):
        start -= 1
    return number_in(line[start : end - 1]) is not None


def opens_interpolated_string(source: str, code_end: int, literal_end: int) -> bool:
    """Whether a `"` whose last code before it ends at `code_end`, and the last
    literal before that at `literal_end`, opens an interpolated string: that
    code ends with one of INTERPOLATING_PREFIXES as a whole word (ends_with_word) with no backquote right before it. Only
    whitespace and comments, which Lean reads as whitespace, lie between the
    two (code_only tracks `code_end`), so `s! /- doc -/ "{x}"` is
    interpolated and `s /- ! -/ "{x}"` is not. A backquote makes the prefix a
    name literal (`` `s! `` is the `Lean.Name` `s!`; ``` ``s! ``` Lean
    refuses), so the string after it is a plain one, whose `{` opens
    nothing."""
    return any(
        ends_with_word(source, code_end, prefix, literal_end)
        and not source.endswith("`" + prefix, literal_end, code_end)
        for prefix in INTERPOLATING_PREFIXES
    )


RAW_STRING = re.compile(r'r(#*)"')
# A character other than `'` and `\`, or one of Lean's escapes.
CHARACTER = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[\\\"'rnt])|[^\\'])'")


def code_only(source: str, keep_literal_delimiters: bool = False) -> str:
    """`source` as scan reads it: comments and literals blanked."""
    return scan(source, keep_literal_delimiters)[0]


def scan(source: str, keep_literal_delimiters: bool = False) -> tuple:
    """`source` with every comment (`--` to the end of the line, `/- ... -/`,
    which nest), string literal (`"..."`, `r"..."`, `r#"..."#`) and character
    literal replaced by spaces. Line breaks are kept, so line numbers hold.
    With `keep_literal_delimiters`, a literal keeps its delimiters (`"`, `r#"`
    and `"#`, `'`) and only what is between them is blanked: its contents
    still cannot pass for code, and the literal is still text where it
    stands, so one after a value or a closing brace is not read as nothing.

    An interpolated string (`s!"..."`, `m!"..."`, `f!"..."`; see
    INTERPOLATING_PREFIXES) is text only between its interpolations: each
    `{...}` is a Lean term, kept with its braces and read as code is (its
    comments and literals blanked, nested strings and interpolations
    included), so `s!"{sorry}"` hides nothing, and neither does
    `s! /- doc -/ "{sorry}"`: whitespace and comments between the prefix and
    its string leave it interpolated, as in Lean. Lean escapes a literal
    brace as `\\{`, which stays text; `{{` opens an interpolation whose term
    starts with `{`, as Lean parses it. An interpolation that never closes
    leaves the rest of the source as code. Every other form Lean reads an
    interpolated string after is not followed: its string is read as a plain
    one here, and unsupported_syntax refuses the file.

    An escaped identifier, `«...»`, is kept as code through its first `»`, so
    a `--`, `/-`, `"` or `'` inside it opens nothing and the code after it is
    still read; one that never closes leaves the rest of the source as code.
    unsupported_syntax refuses a file that holds one.

    Lean looks for a comment only between two tokens, and reads the longest
    token first: the `/-` of `{x : Int //-1 < x}` and `\\/-1`, and the `--` of
    `x <--1`, are the ends of `//`, `\\/` and `<-`, each before a `-`. Which
    tokens there are depends on what the file imports and declares, so a `--`
    or `/-` opens a comment here only where no token can reach it: at the
    start of the source, after whitespace, or after a comment or a literal.
    Anywhere else it is kept as code, and unsupported_syntax refuses the file.
    It also refuses one with a doc comment whose text starts with a comment
    marker (COMMENT_IN_DOC_COMMENT), which is read here as Lean 4.36 reads it.

    Returned with what unsupported_syntax refuses of what only the scan sees,
    as `(index, what)`: each of GLUED_OPENERS met where a token before it may
    reach it, and each COMMENT_IN_DOC_COMMENT."""
    out = list(source)
    size = len(source)

    def blank(start: int, end: int):
        for position in range(start, end):
            if out[position] != "\n":
                out[position] = " "

    # The brace depth of each interpolation the scan is inside, innermost last,
    # and whether it is in an interpolated string's text rather than in code.
    # `code_end` is where the last code before the scan ends: past the last
    # character that is neither whitespace nor in a comment, a literal's
    # closing delimiter included, so it skips comments and nothing else.
    # `literal_end` is where the last literal or piece of an interpolated
    # string's text ends, and `boundary` where that or the last comment does:
    # Lean starts a new token there whatever comes next, and no identifier
    # reaches back past `literal_end`.
    interpolations, in_text, index, refused = [], False, 0, []
    code_end = literal_end = boundary = 0
    while index < size:
        char = source[index]
        if in_text:
            if char == '"':
                if not keep_literal_delimiters:
                    blank(index, index + 1)
                in_text, index = False, index + 1
                code_end = literal_end = boundary = index
            elif char == "\\":
                blank(index, min(index + 2, size))
                index += 2
            elif char == "{":
                interpolations.append(0)
                in_text, index = False, index + 1
                code_end = literal_end = boundary = index
            else:
                blank(index, index + 1)
                index += 1
            continue
        if char == "«":
            # An escaped identifier: kept as code through its `»`, before any
            # comment or literal could start inside it; unclosed, it runs to
            # the end. Its braces are no interpolation's.
            found = source.find("»", index + 1)
            index = code_end = size if found < 0 else found + 1
            continue
        # How many characters at the literal's start and end are its delimiters.
        opening = closing = 0
        separated = index == boundary or source[index - 1] in " \t\r\n"
        opener = source.startswith(("--", "/-"), index)
        comment = opener and separated
        if opener and not separated:
            refused.append((index, source[index : index + 2]))
            index = code_end = index + 1
            continue
        if comment and char == "-":
            end = source.find("\n", index)
            end = size if end < 0 else end
        elif comment:
            # Lean takes the character after the `/-` with it, the third of
            # `/--` and `/-!` or any other, so it opens and closes nothing:
            # `/-/-/` is a whole comment, and `/--/` an open one.
            if DOC_COMMENT_COMMENT.match(source, index):
                refused.append((index, COMMENT_IN_DOC_COMMENT))
            depth, end = 1, min(index + 3, size)
            while end < size and depth:
                if source.startswith("/-", end):
                    depth, end = depth + 1, end + 2
                elif source.startswith("-/", end):
                    depth, end = depth - 1, end + 2
                else:
                    end += 1
        elif char == '"' and opens_interpolated_string(source, code_end, literal_end):
            if not keep_literal_delimiters:
                blank(index, index + 1)
            in_text, index = True, index + 1
            continue
        elif char == '"':
            end = index + 1
            while end < size and source[end] != '"':
                end += 2 if source[end] == "\\" else 1
            opening, closing = 1, int(end < size)
            end = min(end + 1, size)
        elif char == "r" and RAW_STRING.match(source, index) and not inside_identifier(source, index, literal_end):
            hashes = RAW_STRING.match(source, index).group(1)
            found = source.find('"' + hashes, index + 2 + len(hashes))
            end = size if found < 0 else found + 1 + len(hashes)
            opening, closing = 2 + len(hashes), 0 if found < 0 else 1 + len(hashes)
        elif char == "'" and CHARACTER.match(source, index) and not inside_identifier(source, index, literal_end):
            end = CHARACTER.match(source, index).end()
            opening, closing = 1, 1
        else:
            if interpolations and char == "{":
                interpolations[-1] += 1
            elif interpolations and char == "}":
                if interpolations[-1] == 0:
                    # The interpolation's own closing brace: back to its text.
                    interpolations.pop()
                    in_text = True
                else:
                    interpolations[-1] -= 1
            if char not in " \t\r\n":
                code_end = index + 1
            index += 1
            continue
        # A string's `"` is in no token of Lean's, a `'` or `r` is
        # (`xs[i]'h`): the literal may start inside the one before it.
        if char in "'r" and not separated:
            refused.append((index, 'r"' if char == "r" else "'"))
        if not keep_literal_delimiters:
            opening = closing = 0
        blank(index + opening, end - closing)
        index = boundary = max(end, index + 1)
        if not comment:
            code_end = literal_end = index
    return "".join(out), refused


def unsupported_syntax(source: str) -> list:
    """The syntax in `source`'s code (outside its comments and literal text,
    an interpolation's `{...}` included) that code_only does not read as Lean
    does, as `(line, what)`, 1-based, in order: an escaped identifier
    (ESCAPED_IDENTIFIER, once per line, for any `«` or `»`), any of
    UNSUPPORTED_WORDS or UNSUPPORTED_BRACKETED as a whole identifier (not the
    end of a longer one nor a field or qualified name, so `xdbg_trace`,
    `a.dbg_trace`, `℘dbg_trace`, `xtrace[a]` and `trace [a]` are none), any
    interpolating form right after a number's point
    (INTERPOLATING_AFTER_NUMBER), any of GLUED_OPENERS, a name glued to a
    number or an exponent right after its point (GLUED_NUMBER), a doc comment
    that starts with a comment marker (COMMENT_IN_DOC_COMMENT), an
    EXIT_COMMAND, and a name right after any other `#` (NAME_AFTER_HASH).
    `lean_unsupported_syntax` in `soundness/src/lib.rs` reads the same."""
    found, line_start = [], 0
    code, refused = scan(source)
    refused = collections.deque(refused)
    for number, line in enumerate(code.split("\n"), 1):
        hits = []
        while refused and refused[0][0] < line_start + len(line):
            index, what = refused.popleft()
            hits.append((index - line_start, what))
        line_start += len(line) + 1
        hits += [
            (run.start(), GLUED_NUMBER)
            for run in IDENTIFIER_RUN.finditer(line)
            if is_glued_number(run.group())
            or (EXPONENT.match(run.group()) and after_number_point(line, run.start()))
        ]
        guillemets = [column for column in (line.find("«"), line.find("»")) if column >= 0]
        if guillemets:
            hits.append((min(guillemets), ESCAPED_IDENTIFIER))
        hits += [
            (match.start(), EXIT_COMMAND if line.startswith(EXIT_COMMAND, match.start()) else NAME_AFTER_HASH)
            for match in HASH_AND_NAME.finditer(line)
        ]
        for word in INTERPOLATING_PREFIXES + UNSUPPORTED_WORDS:
            for match in re.finditer(re.escape(word), line):
                end = match.end()
                if end < len(line) and is_lean_ident_char(line[end]):
                    continue
                if after_number_point(line, match.start()):
                    hits.append((match.start(), INTERPOLATING_AFTER_NUMBER))
                elif word in UNSUPPORTED_WORDS and ends_with_word(line, end, word):
                    hits.append((match.start(), word))
        for token in UNSUPPORTED_BRACKETED:
            for match in re.finditer(re.escape(token), line):
                if after_number_point(line, match.start()):
                    hits.append((match.start(), INTERPOLATING_AFTER_NUMBER))
                elif ends_with_word(line, match.end() - 1, token[:-1]):
                    hits.append((match.start(), token))
        found += [(number, what) for _, what in sorted(hits, key=lambda hit: hit[0])]
    return found


def unsupported_syntax_message(what: str) -> str:
    """What is wrong with one unsupported_syntax finding, as
    `soundness-registry check-ethlib` says it."""
    if what == ESCAPED_IDENTIFIER:
        return f"escaped identifier `{what}` is not supported by the source-level scanner"
    if what == GLUED_NUMBER:
        return (
            f"a name glued to a number (`{what}`), which Lean reads as two tokens, is not supported "
            "by the source-level scanner"
        )
    if what == INTERPOLATING_AFTER_NUMBER:
        return (
            f"an interpolating form right after a number's point (`{what}`) is not supported by the "
            "source-level scanner"
        )
    if what == COMMENT_IN_DOC_COMMENT:
        return (
            f"a doc comment that starts with a comment marker (`{what}`), which may end elsewhere in "
            "Lean 4.35 than in 4.36, is not supported by the source-level scanner"
        )
    if what == EXIT_COMMAND:
        return (
            f"`{what}`, after which Lean reads nothing more of the file, is not supported by the "
            "source-level scanner"
        )
    if what == NAME_AFTER_HASH:
        return (
            f"a name right after a `#` (`{what}`), which Lean may read as more than one token, is not "
            "supported by the source-level scanner"
        )
    if what in GLUED_OPENERS:
        return (
            f"`{what}` glued to the token before it, which Lean may read as part of that token, is "
            "not supported by the source-level scanner"
        )
    return f"`{what}` takes an interpolated string, which the source-level scanner does not follow"


def forbidden_tokens(source: str) -> list:
    """Every FORBIDDEN_TOKENS word in `source` outside its comments and
    strings, as `(line, word)`, 1-based: a whole identifier, or a whole
    component of a dotted one. `lean_forbidden_tokens` in
    `soundness/src/lib.rs` reads the same."""
    return [
        (number, name.group())
        for number, line in enumerate(code_only(source).split("\n"), 1)
        for name in FIELD_NAME.finditer(line)
        if name.group() in FORBIDDEN_TOKENS
    ]


def refuse_source(source: str):
    """LookupError for the first unsupported_syntax finding in `source`: a
    file the scan cannot read as Lean does is read for nothing, since the
    declarations it finds and the text it blanks need not be Lean's. Then for
    the first of its forbidden_tokens, as `check-ethlib` refuses a file the
    manifest names."""
    found = unsupported_syntax(source)
    if found:
        line, what = found[0]
        raise LookupError(f"line {line}: {unsupported_syntax_message(what)}")
    found = forbidden_tokens(source)
    if found:
        line, word = found[0]
        raise LookupError(
            f"line {line}: `{word}` (a file read here must hold no unproved step, assumed axiom or "
            "skipped kernel check)"
        )


def strip_attributes(line: str, depth: int) -> tuple:
    """`line` past the attribute lists it starts with, and how many `[` are
    still open at its end (`depth`: what the line before left open)."""
    while True:
        if depth == 0:
            if not line.startswith("@["):
                return line, 0
            line, depth = line[2:], 1
        for offset, char in enumerate(line):
            if char == "[":
                depth += 1
            elif char == "]":
                depth -= 1
                if depth == 0:
                    line = line[offset + 1 :].lstrip()
                    break
        else:
            return "", depth


def lean_name(word: str) -> str:
    """The declared name at the start of `word`, without a universe list's `.`."""
    end = 0
    while end < len(word) and (is_lean_ident_char(word[end]) or word[end] in ".«»"):
        end += 1
    return word[:end].rstrip(".")


# A declaration of a Lean file: its full name (empty for an anonymous
# instance), the keyword that declares it, whether code outside the file can
# use it, its 0-based line, and its command from the keyword to the end of
# that line, whitespace collapsed (comments and literals blanked).
Declaration = collections.namedtuple("Declaration", "name kind public index command")


def lean_declarations(source: str) -> list:
    """Every declaration of a Lean file, as `soundness-registry check-ethlib`
    reads them (`lean_declarations` in `soundness/src/lib.rs`): each command
    starts its own line, as in EthLib; attribute lists and modifiers on the
    lines before a declaration's keyword are carried forward to it, and so are
    they across a command that prefixes it with `in` (`set_option ... in`).
    A name is its namespaces, then its own, unless it starts with `_root_.`.
    `namespace A.B` opens one scope per component and `end A.B` closes as many,
    as Lean does, whichever commands opened them. In a file that starts with
    `module`, a declaration is public when it says `public`, or sits in a
    `public section` and does not say `private`; elsewhere, when it does not
    say `private`."""
    code = code_only(source)
    is_module = code.split()[:1] == ["module"]
    # One entry per scope component: ("namespace", name), ("section", public)
    # or ("mutual", None).
    scopes, found, pending, depth = [], [], [], 0
    for index, line in enumerate(code.split("\n")):
        rest = line.strip()
        while True:
            rest, depth = strip_attributes(rest, depth)
            words = rest.split()
            while words and words[0] in LEAN_MODIFIERS:
                pending.append(words.pop(0))
            if not words:
                break
            keyword, names = words[0], words[1:]
            if keyword in LEAN_IN_PREFIXES and "in" in names:
                # The command after `in` follows, on this line or the next.
                rest = " ".join(names[names.index("in") + 1 :])
                continue
            modifiers, pending = pending, []
            if keyword == "namespace" and names:
                scopes += [("namespace", part) for part in names[0].split(".")]
            elif keyword == "section":
                public = "public" in modifiers
                scopes += [("section", public) for _ in (names[0].split(".") if names else [""])]
            elif keyword == "mutual" and not modifiers:
                scopes.append(("mutual", None))
            elif keyword == "end" and not modifiers:
                count = len(names[0].split(".")) if names else 1
                del scopes[max(len(scopes) - count, 0) :]
            elif keyword in LEAN_DECLARATION_KEYWORDS:
                if keyword == "class" and names[:1] == ["inductive"]:
                    names = names[1:]
                name = lean_name(names[0]) if names else ""
                namespace = [value for kind, value in scopes if kind == "namespace"]
                if name.startswith("_root_."):
                    full = name[len("_root_.") :]
                else:
                    full = ".".join(namespace + [name]) if name else ""
                in_public_section = any(kind == "section" and value for kind, value in scopes)
                public = "private" not in modifiers and (
                    "public" in modifiers or not is_module or in_public_section
                )
                found.append(Declaration(full, keyword, public, index, " ".join(words)))
            break
    return found


OPENING_BRACKETS = "([{⟨⦃"
CLOSING_BRACKETS = ")]}⟩⦄"
# The one closing bracket each opening bracket takes.
CLOSING_BRACKET_OF = dict(zip(OPENING_BRACKETS, CLOSING_BRACKETS))


def pair_bracket(open_brackets: list, char: str):
    """Follow `char` on `open_brackets`, the brackets open before it,
    innermost last: an opening bracket is pushed, and a closing one pops the
    innermost. What is wrong with a closing bracket that does not close that
    one (another kind's, as `]` for `{`, or one with nothing open, which
    pops nothing), or None. Lean closes a bracket only with its own kind, so
    brackets are paired, not counted: a count takes `{ ... ]` for a closed
    record."""
    if char in OPENING_BRACKETS:
        open_brackets.append(char)
    elif char in CLOSING_BRACKETS:
        if not open_brackets:
            return f"`{char}` closes no bracket"
        opening = open_brackets.pop()
        if CLOSING_BRACKET_OF[opening] != char:
            return f"`{char}` closes `{opening}`, which only `{CLOSING_BRACKET_OF[opening]}` closes"
    return None


def starts_lean_command(code: str) -> bool:
    """Whether `code`, a line (comments and literals blanked) whose first
    character is not a blank, starts a top-level Lean command: one of
    LEAN_COMMANDS or LEAN_MODIFIERS as a whole word, an attribute list, a `#`
    command, or `deriving instance` (a bare `deriving` clause belongs to the
    declaration above it)."""
    if code.startswith("@[") or re.match(r"#[A-Za-z]", code):
        return True
    end = 0
    while end < len(code) and is_lean_ident_char(code[end]):
        end += 1
    word = code[:end]
    if word == "deriving":
        return re.match(rf"deriving\s+instance(?![{LEAN_WORD_CLASS}'!?])", code) is not None
    return word in LEAN_COMMANDS or word in LEAN_MODIFIERS


def declaration_start(source: str, symbol: str) -> int:
    """The 0-based line of the one declaration whose full name is `symbol` or
    ends with `.` and `symbol`; LookupError when there is none or more."""
    matches = [
        declaration
        for declaration in lean_declarations(source)
        if declaration.name and (declaration.name == symbol or declaration.name.endswith("." + symbol))
    ]
    if not matches:
        raise LookupError(f"no declaration of `{symbol}`")
    if len(matches) > 1:
        names = ", ".join(f"{found.name} (line {found.index + 1})" for found in matches)
        raise LookupError(f"`{symbol}` is ambiguous: {names}")
    return matches[0].index


def instance_start(source: str, header: str) -> int:
    """The 0-based line of the one instance whose command starts with
    `header`, a whole word at its end (`instance : LT Fork` is not
    `instance : LT ForkSet`); LookupError when there is none or more."""
    matches = [
        declaration
        for declaration in lean_declarations(source)
        if declaration.kind == "instance"
        and (declaration.command == header or declaration.command.startswith(header + " "))
    ]
    if len(matches) != 1:
        lines = ", ".join(str(found.index + 1) for found in matches) or "none"
        raise LookupError(f"`{header}` names {len(matches)} instances (lines: {lines}), not one")
    return matches[0].index


def text_from(source: str, start: int, what: str) -> str:
    """The Lean text of the declaration `what` whose keyword is on line `start`
    (0-based): through its last line of code or literals before the next line
    whose code starts in column 0 outside every bracket the declaration
    opened. A comment or literal never ends it, wherever it starts; comment
    lines after its last code or literal are not part of it, but a line
    holding only a literal is, so a value's trailing literal stays in it for
    config_value and declaration_value to refuse. LookupError when its
    brackets never close, when one is closed by another kind's (pair_bracket:
    `{ ... ]`), or when the line that would end it starts no Lean command
    (starts_lean_command): Lean reads such a line (`|> f`, `+ 1`,
    `termination_by`) as more of the declaration, so its text would be cut
    short rather than read whole. A closing bracket with nothing open is
    passed over, as an attribute list's `]` on the keyword's line is."""
    lines, code = source.split("\n"), code_only(source).split("\n")
    kept = code_only(source, keep_literal_delimiters=True).split("\n")
    open_brackets, last = [], start

    def follow(index: int):
        for char in code[index]:
            if char in CLOSING_BRACKETS and not open_brackets:
                continue
            problem = pair_bracket(open_brackets, char)
            if problem is not None:
                raise LookupError(f"`{what}`, line {index + 1}: {problem}")

    follow(start)
    for index in range(start + 1, len(code)):
        if kept[index].strip():
            if not open_brackets and not code[index][0].isspace():
                if not starts_lean_command(code[index]):
                    raise LookupError(
                        f"`{what}` is followed at line {index + 1} by code in column 0 that starts "
                        f"no Lean command (`{code[index].strip()}`), which Lean reads as more of it"
                    )
                break
            last = index
        follow(index)
    else:
        if open_brackets:
            raise LookupError(f"`{what}` opens brackets that never close")
    return "\n".join(lines[start : last + 1]).rstrip()


def declaration_text(source: str, symbol: str) -> str:
    """The Lean text (text_from) of the one declaration whose full name is
    `symbol` or ends with `.` and `symbol`. A file holding syntax the scan
    does not read as Lean does (unsupported_syntax: an escaped identifier, an
    interpolating form other than `s!`, `m!` and `f!` or after a number's
    point, a comment or literal glued to the token before it, a name glued to a
    number, a name right after a `#`, a doc comment that starts with a comment
    marker, or an `#exit`), or one of FORBIDDEN_TOKENS, is a LookupError before
    any declaration is looked for, so fingerprint, config_value and
    declaration_value refuse it too."""
    refuse_source(source)
    return text_from(source, declaration_start(source, symbol), symbol)


def instance_text(source: str, header: str) -> str:
    """The Lean text (text_from) of the one instance `header` names, refused
    as declaration_text refuses a file."""
    refuse_source(source)
    return text_from(source, instance_start(source, header), header)


def fingerprint(source: str, symbol: str) -> str:
    return hashlib.sha256(declaration_text(source, symbol).encode()).hexdigest()


def instance_fingerprint(source: str, header: str) -> str:
    return hashlib.sha256(instance_text(source, header).encode()).hexdigest()


# What eval_integer reads: a literal at most this long, of at most this many
# numbers and operators; no power whose base is above 1 with an exponent above
# MAX_EXPONENT; and no number, intermediate value or result at or above 2^128.
MAX_EXPRESSION_LENGTH = 256
MAX_EXPRESSION_TOKENS = 64
MAX_EXPONENT = 128
VALUE_CEILING = 2**128


def eval_integer(expression: str, limit: int = VALUE_CEILING) -> int:
    """A Lean natural number literal of decimal numbers, `^`, `*`, `+` and `-`
    (`2 ^ 5`, `32 * 10 ^ 9`, `2 ^ 64 - 1`), with Lean's precedence: `^` first
    and to the right, then `*`, then `+` and `-` from the left. Anything else
    (parentheses, a type ascription, a name, nothing at all) is a ValueError:
    a value that cannot be read here fails the check rather than being guessed.

    So is any arithmetic past what a pinned value can be, refused before it is
    computed where it could be costly: a literal longer than
    MAX_EXPRESSION_LENGTH characters or of more than MAX_EXPRESSION_TOKENS
    tokens, a power with a base above 1 and an exponent above MAX_EXPONENT, a
    number or step at or above 2^128, and a result at or above `limit`. So is
    a subtraction below zero, which Lean's `Nat` truncates to 0 and `UInt64`
    wraps: the literal has no one value, so it is not read as either. Every
    step is a loop, so no literal can exhaust the stack either."""
    shown = expression.strip()[:60]
    if len(expression) > MAX_EXPRESSION_LENGTH:
        raise ValueError(f"`{shown}...` is longer than {MAX_EXPRESSION_LENGTH} characters")
    if not re.fullmatch(r"\s*\d+(?:\s*[-+*^]\s*\d+)*\s*", expression):
        raise ValueError(f"`{shown}` is not a literal of numbers, ^, *, + and -")
    tokens = re.findall(r"\d+|[-+*^]", expression)
    if len(tokens) > MAX_EXPRESSION_TOKENS:
        raise ValueError(f"`{shown}` has more than {MAX_EXPRESSION_TOKENS} numbers and operators")

    def bounded(value: int) -> int:
        if value >= VALUE_CEILING:
            raise ValueError(f"`{shown}` reaches 2^128 or more")
        return value

    numbers, operators = [bounded(int(token)) for token in tokens[0::2]], tokens[1::2]
    # `^` from the right: fold each run of powers into one value.
    values, joins = [numbers[-1]], []
    for number, operator in zip(reversed(numbers[:-1]), reversed(operators)):
        if operator == "^":
            exponent = values[-1]
            if number > 1 and exponent > MAX_EXPONENT:
                raise ValueError(f"`{shown}` raises {number} to {exponent}, past {MAX_EXPONENT}")
            values[-1] = bounded(number**exponent)
        else:
            values.append(number)
            joins.append(operator)
    values.reverse()
    joins.reverse()
    # `*` from the left, then `+` and `-`.
    terms, signs = [values[0]], []
    for value, operator in zip(values[1:], joins):
        if operator == "*":
            terms[-1] = bounded(terms[-1] * value)
        else:
            terms.append(value)
            signs.append(operator)
    total = terms[0]
    for term, sign in zip(terms[1:], signs):
        if sign == "+":
            total = bounded(total + term)
        elif term > total:
            raise ValueError(
                f"`{shown}` subtracts {term} from {total}: below zero, where Lean's Nat and UInt64 disagree"
            )
        else:
            total -= term
    if total >= limit:
        raise ValueError(f"`{shown}` is {total}, not below {limit}")
    return total


def outer_level(text: str) -> str:
    """`text` (comments blanked, literals' delimiters kept) with every bracket
    it opens blanked, with all it holds, line breaks and offsets kept: what is
    left is the record's or structure's own level, which a record nested in
    one of its values (`{ ... }`, `( ... )`, `[ ... ]`, `⟨ ... ⟩`, `⦃ ... ⦄`)
    is not part of. A `«` or `»` is a ValueError: an escaped identifier is
    one name to Lean, so a bracket inside it (`«(»`) opens nothing, and
    declaration_text has refused any file holding one before this runs. So
    is a bracket closed by another kind's, a closing one with nothing open
    (pair_bracket), and one that never closes: Lean reads none of them as a
    bracket group."""
    if "«" in text or "»" in text:
        raise ValueError(unsupported_syntax_message(ESCAPED_IDENTIFIER))
    out, open_brackets = list(text), []
    for index, char in enumerate(text):
        inside = bool(open_brackets) or char in OPENING_BRACKETS
        problem = pair_bracket(open_brackets, char)
        if problem is not None:
            raise ValueError(problem)
        if inside and char != "\n":
            out[index] = " "
    if open_brackets:
        raise ValueError(f"`{open_brackets[-1]}` never closes")
    return "".join(out)


# A whole `with` keyword: neither part of a longer name nor a field (`.with`).
WITH_KEYWORD = re.compile(rf"(?<![{LEAN_WORD_CLASS}'!?.])with(?![{LEAN_WORD_CLASS}'!?])")


def outer_entries(fields: str, first_column: int, separators: str) -> list:
    """The entries at the own level (outer_level) of a record or structure
    whose braces or `where` hold `fields` (comments blanked, literals'
    delimiters kept), past the base's `with`, each as the offsets of its
    first character and past its last. `first_column` is the column of the
    first character of `fields` in its line.

    They are split as Lean's `sepByIndent` splits them: at one of
    `separators` (a record's `,`, a `where` structure's `;`), and at a line
    break before a line whose first character is in the column of the first
    entry. A separator with no entry before it (right after the `with` or
    the start, or right after another separator: `, Y := 1`, `Y := 1,, X :=
    9`) is a ValueError, since Lean reads no empty entry; one after the last
    entry is Lean's trailing separator, and ends that entry. A line indented further continues the entry before it
    (its value, or binders: `nested\n    X := 9` is `nested X := 9`, which
    sets `nested`), and so does a line after a `.` or starting with one,
    whatever its column: Lean reads the left-hand side `nested.\n  X` as
    the one name `nested.X`. A line starting with `"` continues the entry
    before it too (a string literal's closing delimiter, or no entry Lean
    would read). A line indented less than the first entry, which ends the
    block in Lean, is a ValueError. A bracket group at the own level is part
    of the entry it stands in: its opening bracket is read as any other
    character there, so it starts an entry when none is open (`{ mainnet with
    (0) }` holds the entry `(0)`, which entry_problem refuses, not none) and
    is held to the column of the first entry at the start of a line; what it
    holds, on whatever line, only extends that entry. An entry ends past the
    last character it holds, a bracket group's included, so `X := 8 (1)` is
    all of `8 (1)`, not `8`."""
    outer = outer_level(fields)
    keyword = WITH_KEYWORD.search(outer)
    begin = keyword.end() if keyword is not None and ":=" not in outer[: keyword.start()] else 0

    def column(offset: int) -> int:
        line_start = outer.rfind("\n", 0, offset) + 1
        return offset - line_start + (first_column if line_start == 0 else 0)

    # The bracket depth before each character, as outer_level counts it; the
    # `with` (or the start) is at the own level, so it is 0 at `begin`.
    # outer_level has refused any bracket it could not pair, so a count
    # follows its pairs.
    entries, start, last, entry_column, at_line_start, depth = [], None, None, None, False, 0
    for index in range(begin, len(outer)):
        char, raw = outer[index], fields[index]
        held = depth > 0
        if raw in OPENING_BRACKETS:
            depth += 1
        elif raw in CLOSING_BRACKETS and depth > 0:
            depth -= 1
        if raw == "\n":
            at_line_start = True
            continue
        if raw in " \t\r":
            continue
        if held and start is not None:
            # Inside a bracket group opened before it: part of that entry.
            at_line_start, last = False, index
            continue
        if char in separators:
            if start is None:
                line = fields[fields.rfind("\n", 0, index) + 1 :].partition("\n")[0].strip()
                raise ValueError(f"`{line}` has an empty entry before a `{char}`: Lean reads none")
            entries.append((start, last + 1))
            start, at_line_start = None, False
            continue
        new_line = at_line_start and raw != '"'
        if new_line and entry_column is not None and column(index) < entry_column:
            line = fields[index:].partition("\n")[0].strip()
            raise ValueError(f"`{line}` is indented less than the first entry")
        if start is None:
            start = index
            entry_column = column(index) if entry_column is None else entry_column
        elif new_line and column(index) == entry_column and outer[last] != "." and char != ".":
            entries.append((start, last + 1))
            start = index
        at_line_start, last = False, index
    if start is not None:
        entries.append((start, last + 1))
    return entries


def assigned_value(text: str, field: str, limit: int, first_column: int, separator: str):
    """The value the fields `text` of a record or structure (comments blanked,
    literals' delimiters kept), whose first character is in column
    `first_column` and whose entries `separator` separates, give `field`, `None` when the field does not occur at
    their own level (outer_level). Only that level is read: a record nested
    in one of the values sets its own fields, not these. Every occurrence of
    the field there as a whole identifier has to start an entry
    (outer_entries: not continue a line above, as `nested.\n  X` or a binder
    on a line indented further does) and be `FIELD := VALUE`, the whole
    value (the rest of its entry, up to `separator` or the next entry) on
    the line of its `:=` and an eval_integer literal below `limit`; any other (`:=` on the next line, a value continued past
    its line, the field read in another value or bound by a `let` in one), a
    value that cannot be read, or a second occurrence is a ValueError, so a
    field `text` does set is never taken for one it leaves out, nor read as a
    part of its value. A `'` before the field continues an identifier only
    after an identifier character: after a blank, it closes a character
    literal, and the field after it is still an occurrence."""
    outer = outer_level(text)
    word, field_pattern = LEAN_WORD_CLASS, re.escape(field)
    found = list(re.finditer(rf"(?<![{word}.!?])(?<![{word}.'!?]'){field_pattern}(?![{word}'!?])", outer))
    if not found:
        return None
    if len(found) > 1:
        raise ValueError(f"{field} occurs {len(found)} times")
    entry_end = dict(outer_entries(text, first_column, separator)).get(found[0].start())
    if entry_end is None:
        raise ValueError(f"{field} is not at the start of an entry")
    assignment = re.compile(r"[ \t]*:=").match(text, found[0].end(), entry_end)
    if not assignment:
        raise ValueError(f"{field} is not followed by `:=` and its value on the same line")
    first_line, _, continuation = text[assignment.end() : entry_end].partition("\n")
    if continuation.strip():
        raise ValueError(f"{field}'s value continues past its line")
    return eval_integer(first_line, limit)


def record_base(fields: str):
    """The base of a record whose braces hold `fields` (comments blanked):
    the expression before the first `with` at its own level, whitespace
    collapsed, or None when it has none (no such `with`, or an entry before
    it, as in a `match ... with` inside a value)."""
    outer = outer_level(fields)
    keyword = WITH_KEYWORD.search(outer)
    if keyword is None or ":=" in outer[: keyword.start()]:
        return None
    return " ".join(fields[: keyword.start()].split())


# A plain field name, which the left-hand side of every entry at a record's
# own level has to be: one Lean identifier with no `.`.
FIELD_NAME = re.compile(rf"[{LEAN_IDENT_FIRST_CLASS}][{LEAN_WORD_CLASS}'!?]*")


def entry_problem(fields: str, first_column: int, declaration: str, separator: str):
    """Why the first entry (outer_entries, split at `separator`, the
    declaration's own: a record's `,`, a `where` structure's `;`, as
    assigned_value splits them) of a record or structure whose braces or
    `where` hold `fields` (comments blanked, literals' delimiters kept; its
    first character in column `first_column`) that is not `NAME := VALUE` is
    not, said of `declaration`, or None when every entry is. The other
    form's separator is no separator here, and an entry holding it at its
    own level is refused, whatever the value around it: in a record, any
    `;` (`{ mainnet with X := 9, Y := 1; }` is a parse error, Lean 4.36),
    since a value holding one (`by exact 1; done`, `let a := 1; a`) is not
    read here, while one inside a bracket group (`(by exact 1; done)`) is
    that group's; a `;` in its base (`{ mainnet; with X := 9 }`, a parse
    error, Lean 4.36) is refused too; in a `where` structure, any `,` (`X := 9,` above `W := 2`
    is a parse error, Lean 4.36), since a value holding one (`∀ x, p`,
    `match a, b with ...`) is not read here. An entry has to
    hold a `:=` at its own level (outer_level), and its own text before the
    first one, brackets and all, trimmed of spaces and tabs, has to be one
    plain field name (FIELD_NAME). Lean reads a name alone (`{ mainnet with
    X }`, `toInner.X`) as `X := X`, a value from scope; `1 := 9` as an update
    of field 1 by position; `nested[0] := 9` as an update of an element; and
    `toParent.X := 9`, or `nested.` and `X := 9` on the next line, as one of
    another structure's field: each can set the field read without naming it
    as `FIELD := VALUE`. A later `:=` in the same entry is part of its
    value, and the value, the entry's text after its first `:=` trimmed of
    spaces, tabs and line breaks, has to hold something: `{ mainnet with
    Y := }` is no record Lean reads. An entry that is a bracket group alone
    (`{ mainnet with (0) }`) has no `:=` at its own level."""
    outer = outer_level(fields)
    for start, end in outer_entries(fields, first_column, separator):
        shown = " ".join(fields[start:end].split())
        if separator == "," and ";" in outer[start:end]:
            return (
                f"an entry of {declaration}, `{shown}`, has a `;` at its own level: `,` alone separates "
                "a record's entries, and no value holding a `;` is read"
            )
        if separator == ";" and "," in outer[start:end]:
            return (
                f"an entry of {declaration}, `{shown}`, has a `,` at its own level: `;` alone separates "
                "a `where` structure's entries, and no value holding a `,` is read"
            )
        assignment = outer.find(":=", start, end)
        if assignment < 0:
            return (
                f"an entry of {declaration}, `{shown}`, has no `:=`: Lean reads a field named alone "
                "(`{ mainnet with X }`) as `X := X`, a value from scope"
            )
        name = fields[start:assignment].strip(" \t")
        if not FIELD_NAME.fullmatch(name):
            return f"an entry of {declaration} sets `{' '.join(name.split())}`, not a field by its name"
        if not fields[assignment + 2 : end].strip(" \t\r\n"):
            return f"an entry of {declaration}, `{name} :=`, has no value"
    # Every `;` past the `with` is in an entry, so one left is in the base.
    if separator == "," and ";" in outer:
        return (
            f"the base of {declaration} has a `;` at its own level: `,` alone separates a record's "
            "entries, and no base holding a `;` is read"
        )
    return None


def closing_bracket(text: str, opening: int):
    """Where the bracket at `opening` in `text` (comments blanked) closes, None
    when it does not. A bracket closed by another kind's on the way
    (pair_bracket: `{ mainnet with Y := 1 ]`) is a ValueError, since Lean
    reads no bracket as closed by it."""
    open_brackets = []
    for index in range(opening, len(text)):
        problem = pair_bracket(open_brackets, text[index])
        if problem is not None:
            raise ValueError(problem)
        if text[index] in CLOSING_BRACKETS and not open_brackets:
            return index
    return None


def config_value(source: str, declaration: str, field: str) -> int:
    """What the configuration or preset `declaration` of `source` sets `field`
    to. The declaration has to be `def NAME : TYPE where FIELDS` or
    `def NAME : TYPE := { ... }` with nothing after the closing brace, and the
    field is read from those fields alone. Any other form (the record passed
    to a function, `|> ...` after it) is a ValueError before any field is
    read, since the value it ends with need not be the one written. A
    declaration other than `mainnet` that does not set the field at its own
    level takes `mainnet`'s, read the same way, only when its braces hold
    `mainnet with ...` (record_base is `mainnet` and nothing else); a `where`
    structure, a record with no base, or one on any other base (`sepolia`,
    `mainnet, other`, `(mainnet)`) is a ValueError, and so is a value that
    cannot be read. So is a declaration with an entry at its own level that
    is not `NAME := VALUE` (entry_problem: `1 := 9`, by position, or `X`
    alone, or the other form's separator at its own level: a record's `;`,
    a `where` structure's `,`), checked before any field is read,
    returned or taken from `mainnet`. Every value pinned from a
    configuration or preset is a `UInt64` field, so one at or above 2^64 is a
    ValueError too."""
    text = code_only(declaration_text(source, declaration), keep_literal_delimiters=True)
    header = rf"\s*def\s+{re.escape(declaration)}\s*:\s*[{LEAN_WORD_CLASS}'!?.]+\s*"
    structure = re.match(header + r"where\b", text)
    record = re.match(header + r":=\s*\{", text)
    closing = closing_bracket(text, record.end() - 1) if record else None
    if structure:
        fields_start = structure.end()
        fields = text[fields_start:]
    elif closing is not None and not text[closing + 1 :].strip():
        fields_start = record.end()
        fields = text[fields_start:closing]
    else:
        raise ValueError(
            f"{declaration} is not `def {declaration} : TYPE where ...` nor "
            f"`def {declaration} : TYPE := {{ ... }}` with nothing after the closing brace"
        )
    # The declaration's text starts a line, so this is the column Lean sees.
    first_column = fields_start - (text.rfind("\n", 0, fields_start) + 1)
    # A `where` structure's entries are separated by `;`, a record's by `,`:
    # one separator, so entries are validated where the field is looked up.
    separator = ";" if structure else ","
    problem = entry_problem(fields, first_column, declaration, separator)
    if problem is not None:
        raise ValueError(problem)
    value = assigned_value(fields, field, 2**64, first_column, separator)
    if value is not None:
        return value
    base = None if structure or declaration == "mainnet" else record_base(fields)
    if base is None:
        raise ValueError(f"{declaration} does not set {field}")
    if base != "mainnet":
        raise ValueError(f"{declaration} does not set {field}, and its base `{base}` is not `mainnet`")
    return config_value(source, "mainnet", field)


def declaration_value(source: str, declaration: str) -> int:
    """The value of `def NAME : TYPE := VALUE`, VALUE an eval_integer literal or
    `UInt64.ofNat (LITERAL)` of a literal below 2^64; anything else is a
    ValueError. A literal of a TYPE other than `Nat` has to be below 2^64 too,
    since anything but a `Nat` this file pins is a 64-bit value; a `Nat`, below
    eval_integer's 2^128."""
    text = code_only(declaration_text(source, declaration), keep_literal_delimiters=True)
    found = re.fullmatch(rf"\s*def\s+\S+\s*:\s*([{LEAN_WORD_CLASS}'!?.]+)\s*:=\s*(.*?)\s*", text, re.S)
    if not found:
        raise ValueError(f"{declaration} is not `def NAME : TYPE := VALUE`")
    declared_type, literal = found.groups()
    of_nat = re.fullmatch(r"UInt64\.ofNat\s*\((.*)\)", literal, re.S)
    if not of_nat:
        return eval_integer(literal, VALUE_CEILING if declared_type == "Nat" else 2**64)
    value = eval_integer(of_nat.group(1))
    if value >= 2**64:
        raise ValueError(f"{declaration} is UInt64.ofNat of {value}, which wraps")
    return value


def constant_problem(source: str, path: str, declaration: str, field, value: int):
    """Why `source` (the file `path`) does not set what PINNED_CONSTANTS says,
    or None when it does."""
    what = f"{declaration}'s {field}" if field is not None else declaration
    try:
        found = declaration_value(source, declaration) if field is None else config_value(source, declaration, field)
    except (LookupError, ValueError) as error:
        return f"{path}: cannot read {what}: {error}"
    if found != value:
        return f"{path}: {what} is {found}, the transliteration uses {value}"
    return None


# ---------------------------------------------------------------------------
# The EthLib checkout, read as the blobs of one commit.
# ---------------------------------------------------------------------------


class CheckoutError(Exception):
    """A git command that failed, or a file or directory of the checkout that
    is not what the commit holds."""


# What a caller's environment can set to make git read another repository,
# work tree, index, object store, replacement refs or configuration than the
# checkout's own, read a path as a pattern, or give a repository `git init`
# makes another template (hooks among it) or object format: removed from
# every git command here (`GIT_ENVIRONMENT_OVERRIDES` in `soundness/src/lib.rs`
# is the same list, and `verify.sh` and `planted/run.sh` unset it).
GIT_ENVIRONMENT_OVERRIDES = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_REPLACE_REF_BASE",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_TEMPLATE_DIR",
    "GIT_DEFAULT_HASH",
    "GIT_GLOB_PATHSPECS",
    "GIT_NOGLOB_PATHSPECS",
    "GIT_ICASE_PATHSPECS",
    "GIT_LITERAL_PATHSPECS",
)


def git_environment() -> dict:
    """This process's environment without GIT_ENVIRONMENT_OVERRIDES."""
    return {key: value for key, value in os.environ.items() if key not in GIT_ENVIRONMENT_OVERRIDES}


def git(root: pathlib.Path, *args: str) -> bytes:
    """What `git` prints in the checkout. `--no-replace-objects`, so that a
    `git replace` cannot swap the pinned commit's objects for others, and
    `--literal-pathspecs`, so that a path names itself and no pattern, under
    git_environment."""
    command = ["git", "--no-replace-objects", "--literal-pathspecs", "-C", str(root), *args]
    try:
        done = subprocess.run(command, capture_output=True, env=git_environment())
    except OSError as error:
        raise CheckoutError(f"cannot run git {list(args)}: {error}") from error
    if done.returncode != 0:
        raise CheckoutError(f"git {list(args)} failed in {root}: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def head_of(root: pathlib.Path) -> str:
    return git(root, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()


def relative_path_problem(path: str):
    """Why `path` cannot name a file or directory below a checkout's root
    (empty, absolute, with an empty, `.` or `..` component, or a NUL, a
    backslash or another control character), or None when it can. A control
    character is one of category Cc (U+0000 to U+001F, U+007F to U+009F), as
    Rust's `char::is_control` counts them for `relative_path_problem` in
    `soundness/src/lib.rs`."""
    if not path:
        return "an empty path"
    if any(unicodedata.category(char) == "Cc" or char == "\\" for char in path):
        return f"`{path!r}` holds a control character or a backslash"
    if path.startswith("/") or any(part in ("", ".", "..") for part in path.split("/")):
        return f"`{path}` is not a relative path of plain components"
    return None


def reference_problem(reference: str):
    """What is wrong with an EthLib reference `<path>.lean#<symbol>`, as
    `ethlib_ref_problem` in `soundness/src/lib.rs` says it, or None."""
    if not reference:
        return "an empty EthLib reference"
    if any(char.isspace() for char in reference):
        return f"EthLib reference `{reference}` has whitespace in it"
    path, separator, symbol = reference.partition("#")
    if (
        not separator
        or not symbol
        or "#" in symbol
        or not path.endswith(".lean")
        or path.removesuffix(".lean").endswith("/")
        or relative_path_problem(path) is not None
        or relative_path_problem(path.removesuffix(".lean")) is not None
    ):
        return f"EthLib reference `{reference}` is not shaped <path>.lean#<symbol>"
    return None


# The Lean commands a manifest reference may name (`LeanKind` in
# `soundness/src/lib.rs`), and the roles it may play (`EthlibRole`): a theorem
# is a proof, anything else a spec.
MANIFEST_KINDS = ("def", "theorem", "structure", "inductive", "abbrev")
MANIFEST_ROLES = ("spec", "proof")
MANIFEST_FIELDS = {"ref", "kind", "role", "invariants", "summary"}


def manifest_entry_problems(entry: dict) -> list:
    """What is wrong with one `[[reference]]` table, which has exactly
    MANIFEST_FIELDS: a `ref` not shaped `<path>.lean#<symbol>`, a `kind` or
    `role` that is not one of its words, a role that does not fit the kind, an
    `invariants` that is not a non-empty list of distinct non-empty strings,
    or a `summary` that is not a string with something besides blanks in it.
    Each value's type is checked before it is used."""
    reference, kind, role = entry["ref"], entry["kind"], entry["role"]
    if not isinstance(reference, str):
        return [f"`ref` {reference!r} is no string"]
    problems = []
    if (problem := reference_problem(reference)) is not None:
        problems.append(problem)
    if not isinstance(kind, str) or kind not in MANIFEST_KINDS:
        problems.append(f"`{reference}`: kind {kind!r} is none of {', '.join(MANIFEST_KINDS)}")
    if not isinstance(role, str) or role not in MANIFEST_ROLES:
        problems.append(f"`{reference}`: role {role!r} is none of {', '.join(MANIFEST_ROLES)}")
    elif isinstance(kind, str) and (role == "proof") != (kind == "theorem"):
        problems.append(f"`{reference}`: role {role} does not fit kind {kind!r} (a theorem is a proof, anything else a spec)")
    invariants = entry["invariants"]
    if (
        not isinstance(invariants, list)
        or not invariants
        or not all(isinstance(invariant, str) and invariant for invariant in invariants)
        or len(set(invariants)) != len(invariants)
    ):
        problems.append(f"`{reference}`: invariants {invariants!r} is not a non-empty list of distinct non-empty strings")
    summary = entry["summary"]
    if not isinstance(summary, str) or not summary.strip():
        problems.append(f"`{reference}`: summary {summary!r} is not a string with text in it")
    return problems


def manifest_problems(text: str) -> tuple:
    """(the commit `ethlib_manifest.toml` pins, or None; what is wrong with
    it). It has to be TOML of exactly `schema = 1`, `ethlib_commit` (40
    lowercase hex digits) and a non-empty list of `[[reference]]` tables, each
    of exactly the fields the soundness crate reads and valid as
    manifest_entry_problems says, no `ref` listed twice. Every value's type is
    checked before it is used, so a malformed manifest is reported, never
    raised. Nothing in the checkout is read before this passes."""
    try:
        manifest = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return None, [f"{MANIFEST.name} is not TOML: {error}"]
    problems = []
    extra = sorted(set(manifest) - {"schema", "ethlib_commit", "reference"})
    if extra:
        problems.append(f"{MANIFEST.name} has keys the schema does not define: {extra}")
    schema = manifest.get("schema")
    if type(schema) is not int or schema != 1:
        problems.append(f"{MANIFEST.name}'s schema is {schema!r}, not 1")
    commit = manifest.get("ethlib_commit")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        problems.append(f"{MANIFEST.name}'s ethlib_commit {commit!r} is not 40 lowercase hex digits")
        commit = None
    references = manifest.get("reference")
    if not isinstance(references, list) or not references:
        problems.append(f"{MANIFEST.name} lists no [[reference]]")
        references = []
    seen = set()
    for entry in references:
        if not isinstance(entry, dict) or set(entry) != MANIFEST_FIELDS:
            shown = sorted(entry) if isinstance(entry, dict) else entry
            problems.append(f"{MANIFEST.name}: a [[reference]] holds {shown!r}, not {sorted(MANIFEST_FIELDS)}")
            continue
        problems += [f"{MANIFEST.name}: {problem}" for problem in manifest_entry_problems(entry)]
        reference = entry["ref"]
        if isinstance(reference, str):
            if reference in seen:
                problems.append(f"{MANIFEST.name} lists `{reference}` twice")
            seen.add(reference)
    return (commit if not problems else None), problems


def own_path_problems() -> list:
    """Every path this script reads in a checkout that is not a plain relative
    path: checked with the manifest, before anything in the checkout is."""
    references = list(PORTED) + list(PORTED_INSTANCES)
    problems = [
        f"{reference}: {problem}"
        for reference in PORTED
        if (problem := reference_problem(reference)) is not None
    ]
    for reference in PORTED_INSTANCES:
        path, separator, header = reference.partition("#")
        if not separator or not header.startswith("instance ") or not path.endswith(".lean"):
            problems.append(f"{reference}: not shaped <path>.lean#instance <header>")
        elif (problem := relative_path_problem(path)) is not None:
            problems.append(f"{reference}: {problem}")
    paths = [path for path, *_ in PINNED_CONSTANTS] + [anchor_suite(preset, handler) for preset, handler in ANCHOR_SUITES]
    problems += [f"{path}: {problem}" for path in paths if (problem := relative_path_problem(path)) is not None]
    assert references, "the transliteration fingerprints something"
    return problems


class Checkout:
    """An EthLib checkout whose every file is read as its blob at `commit`."""

    def __init__(self, root: pathlib.Path, commit: str):
        self.root, self.commit = root, commit

    def committed_entry(self, path: str) -> tuple:
        """(mode, type, size) of the one entry the commit holds at `path`, from
        `git ls-tree -l`; CheckoutError when it holds none, or more."""
        listing = git(self.root, "ls-tree", "-l", "-z", self.commit, "--", f"./{path}")
        entries = [entry for entry in listing.split(b"\0") if entry]
        if len(entries) != 1:
            raise CheckoutError(f"{path}: {self.commit} holds {len(entries)} entries at this path, not one")
        meta, _, name = entries[0].partition(b"\t")
        fields = meta.decode(errors="replace").split()
        if name.decode(errors="replace") != path or len(fields) != 4:
            raise CheckoutError(f"{path}: git ls-tree printed `{entries[0]!r}` for it")
        mode, kind, _, size = fields
        return mode, kind, size

    def open_below_root(self, path: str, flags: int) -> int:
        """A descriptor of `path`, opened one component at a time from the
        root's own descriptor, none followed if it is a symbolic link (the
        root itself is opened as given). CheckoutError for a path that is not
        a plain relative one (relative_path_problem), before anything is
        opened."""
        problem = relative_path_problem(path)
        if problem is not None:
            raise CheckoutError(f"{path}: {problem}")
        parts = path.split("/")
        try:
            directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError as error:
            raise CheckoutError(f"{path}: cannot open {self.root}: {error}") from error
        try:
            for part in parts[:-1]:
                inner = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
                os.close(directory)
                directory = inner
            return os.open(parts[-1], flags | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        except OSError as error:
            raise CheckoutError(
                f"{path}: cannot open it in {self.root} through no symbolic link: {error}"
            ) from error
        finally:
            os.close(directory)

    def read(self, path: str) -> str:
        """The text of `path`, which the commit has to hold as a regular file
        and the checkout as a regular file reached through no symbolic link,
        of the blob's size and byte for byte the blob. The two are compared
        directly rather than through `git status`, which git's index flags can
        keep from seeing an edit; a path the commit does not hold, an
        untracked file among them, fails, and so do a symbolic link (to a copy
        of the right bytes too) and a FIFO, opened without waiting for a
        writer. At most one byte past the blob's size is read."""
        mode, kind, size = self.committed_entry(path)
        if mode not in ("100644", "100755") or kind != "blob":
            raise CheckoutError(f"{path}: a {kind} of mode {mode} at {self.commit}, not a regular file")
        expected = int(size)
        descriptor = self.open_below_root(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            status = os.fstat(descriptor)
            if not stat.S_ISREG(status.st_mode):
                raise CheckoutError(f"{path}: not a regular file in {self.root}")
            if status.st_size != expected:
                raise CheckoutError(
                    f"{path}: the copy in {self.root} is {status.st_size} bytes and its blob at "
                    f"{self.commit} {expected}: the working tree changed it"
                )
            chunks, remaining = [], expected + 1
            while remaining > 0:
                chunk = os.read(descriptor, min(remaining, 1 << 20))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
        finally:
            os.close(descriptor)
        on_disk = b"".join(chunks)
        # `./` makes the path relative to the root, not to the repository's top.
        committed = git(self.root, "cat-file", "blob", f"{self.commit}:./{path}")
        if on_disk != committed:
            raise CheckoutError(f"{path}: the copy in {self.root} is not its blob at {self.commit}: the working tree changed it")
        try:
            return committed.decode()
        except UnicodeDecodeError as error:
            raise CheckoutError(f"{path}: not UTF-8 at {self.commit}: {error}") from error

    def names(self, path: str) -> list:
        """The entries of the directory `path` at the commit, sorted, which have
        to be exactly the entries it holds on disk, reached through no
        symbolic link: an untracked one fails, and so does one missing."""
        mode, kind, _ = self.committed_entry(path)
        if kind != "tree":
            raise CheckoutError(f"{path}: a {kind} of mode {mode} at {self.commit}, not a directory")
        listing = git(self.root, "ls-tree", "--name-only", "-z", f"{self.commit}:./{path}")
        committed = sorted(name for name in listing.decode().split("\0") if name)
        descriptor = self.open_below_root(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            on_disk = sorted(os.listdir(descriptor))
        except OSError as error:
            raise CheckoutError(f"{path}: cannot list it in {self.root}: {error}") from error
        finally:
            os.close(descriptor)
        if on_disk != committed:
            extra = sorted(set(on_disk) - set(committed))
            missing = sorted(set(committed) - set(on_disk))
            raise CheckoutError(
                f"{path}: the working tree holds {extra} beyond its tree at {self.commit}, and lacks {missing}"
            )
        return committed


def open_checkout(root: pathlib.Path, pinned: str, allow_commit_mismatch: bool) -> tuple:
    """(the checkout read at `pinned`, or None when `pinned` is no full commit
    id or git cannot read the checkout's `HEAD`; the problems; a warning).
    `HEAD` other than `pinned` is a problem, or with `allow_commit_mismatch` a
    warning; nothing else is relaxed."""
    if not re.fullmatch(r"[0-9a-f]{40}", pinned):
        return None, [f"the pinned commit {pinned!r} is not 40 lowercase hex digits"], None
    try:
        head = head_of(root)
    except CheckoutError as error:
        return None, [f"cannot read the commit of {root}: {error}"], None
    if head == pinned:
        return Checkout(root, pinned), [], None
    mismatch = f"{root} is at {head}, and the manifest pins {pinned}"
    if allow_commit_mismatch:
        return Checkout(root, pinned), [], mismatch
    return Checkout(root, pinned), [f"{mismatch} (check out the pinned commit, or pass --allow-commit-mismatch)"], None


def every_fingerprint(checkout: Checkout) -> list:
    """(reference, fingerprint or the error reading it) for every `PORTED`
    declaration and `PORTED_INSTANCES` instance, in that order."""
    found = []
    for reference in list(PORTED) + list(PORTED_INSTANCES):
        path, _, selector = reference.partition("#")
        try:
            source = checkout.read(path)
            if reference in PORTED:
                found.append((reference, fingerprint(source, selector)))
            else:
                found.append((reference, instance_fingerprint(source, selector)))
        except (CheckoutError, LookupError) as error:
            found.append((reference, error))
    return found


def fingerprint_problems(checkout: Checkout) -> tuple:
    """(the problems, how many fingerprints matched)."""
    problems, matched = [], 0
    pinned = {**PORTED, **PORTED_INSTANCES}
    for reference, current in every_fingerprint(checkout):
        if isinstance(current, Exception):
            problems.append(f"{reference}: {current}")
        elif current != pinned[reference]:
            problems.append(
                f"{reference} changed at {checkout.root}: read it again, update its "
                f"transliteration, then its fingerprint ({current})"
            )
        else:
            matched += 1
    return problems, matched


def constant_problems(checkout: Checkout) -> tuple:
    """(every `PINNED_CONSTANTS` value that the checkout sets otherwise, or that
    cannot be read there; how many it sets as pinned)."""
    problems, matched = [], 0
    for path, declaration, field, value in PINNED_CONSTANTS:
        try:
            source = checkout.read(path)
        except CheckoutError as error:
            problems.append(str(error))
            continue
        problem = constant_problem(source, path, declaration, field, value)
        if problem is None:
            matched += 1
        else:
            problems.append(problem)
    return problems, matched


# A block mapping entry as YAML reads one: a key in column 0, then `:`
# followed by a blank or the end of the line. `key:value` is no entry: YAML
# reads it as one plain scalar.
META_ENTRY = re.compile(r"([a-z_]+):(?:[ \t](.*))?")


def read_meta(text: str, keys: set) -> dict:
    """A consensus-specs `meta.yaml` of scalars and flow lists: `key: value`
    lines (META_ENTRY), a value folded onto the lines after it, indented with
    spaces. It has to hold exactly `keys`, each once; a line that is neither
    an entry nor a continuation (`key:value` among them), a blank line, a
    continuation with no key before it, or one indented with a tab, which
    YAML refuses as indentation, is a ValueError.

    Lines end only at YAML 1.2's line breaks (`\\r\\n`, `\\n`, `\\r`), never at
    the others str.splitlines breaks at (`\\v`, `\\f`, `\\x1c` to `\\x1e`,
    `\\x85`, `\\u2028`, `\\u2029`): those, and every other control character
    but a tab and the line breaks, are a ValueError before any line is read,
    so no value is split where YAML reads one line. Only a space or a tab
    is a blank, as in YAML: a value is trimmed of those alone, so another
    space (`55\\u00a0`) stays in it and fails its value's check."""
    for offset, char in enumerate(text):
        if (unicodedata.category(char) == "Cc" and char not in "\t\n\r") or char in "  ":
            raise ValueError(
                f"holds {char!r} at offset {offset}: a control character other than a tab or a line break, "
                "or a line or paragraph separator"
            )
    lines = re.split(r"\r\n|\r|\n", text)
    # A break at the end ends the last line rather than starting an empty one.
    if lines[-1] == "":
        lines.pop()
    meta, key = {}, None
    for number, line in enumerate(lines, start=1):
        if not line.strip(" \t"):
            raise ValueError(f"line {number} is blank")
        if line[0] in " \t":
            if key is None:
                raise ValueError(f"line {number} continues no key")
            indentation = line[: len(line) - len(line.lstrip(" \t"))]
            if "\t" in indentation:
                raise ValueError(f"line {number} is indented with a tab")
            meta[key] = (meta[key] + " " + line.strip(" \t")).strip(" \t")
            continue
        entry = META_ENTRY.fullmatch(line)
        if entry is None:
            raise ValueError(f"line {number} is not `key: value`: `{line}`")
        key, value = entry.group(1), entry.group(2) or ""
        if key in meta:
            raise ValueError(f"`{key}` is given twice")
        meta[key] = value.strip(" \t")
    if set(meta) != set(keys):
        raise ValueError(f"holds {sorted(meta)}, not {sorted(keys)}")
    return meta


def yaml_list(text: str) -> str:
    """A flow list of u64s, `[1, 2]` or `[]`, as the vectors file writes one:
    `1,2`, or `-` for none. Anything else (`[3,,4]`, a missing bracket, an
    element that is not a decimal u64) is a ValueError. Only spaces and tabs
    are trimmed around an element, as in YAML."""
    if not (text.startswith("[") and text.endswith("]")):
        raise ValueError(f"`{text}` is not a [...] list")
    inner = text[1:-1].strip(" \t")
    if not inner:
        return "-"
    return ",".join(str(u64_value(item.strip(" \t"))) for item in inner.split(","))


def decimal_below(text: str, ceiling: int) -> int:
    """`text`, a decimal number below `ceiling`, or a ValueError."""
    if not DECIMAL.fullmatch(text) or int(text) >= ceiling:
        raise ValueError(f"`{text}` is not a decimal number below {ceiling}")
    return int(text)


# EthLib's consensus-specs custody suites, by preset and handler, and the keys
# each case's meta.yaml holds.
ANCHOR_KEYS = {
    "get_custody_groups": {"node_id", "custody_group_count", "result"},
    "compute_columns_for_custody_group": {"custody_group", "result"},
}
ANCHOR_SUITES = [(preset, handler) for preset in PRESETS for handler in ANCHOR_KEYS]


def anchor_suite(preset: str, handler: str) -> str:
    return f"tests/consensus/networking/{preset}/fulu/networking/{handler}/pyspec_tests"


def check_anchors(checkout: Checkout, vectors: list) -> tuple:
    """Replay EthLib's consensus-specs custody vectors through the
    transliteration, both presets, and match them with the vectors here:
    (the problems, how many cases were replayed). A row pinning a case that
    breaks the file's schema (schema_problems, which vector_problems reports)
    is named as such rather than read: the fields it lacks or gives in another
    form are never looked up."""
    problems = []
    pinned = {
        fields["case"]: (component, fields)
        for _, component, fields in vectors
        if fields.get("case", "").startswith("consensus-specs/")
    }
    malformed = {name for name, (component, fields) in pinned.items() if schema_problems(component, fields)}
    replayed = 0
    for preset, handler in ANCHOR_SUITES:
        suite = anchor_suite(preset, handler)
        try:
            cases = checkout.names(suite)
        except CheckoutError as error:
            problems.append(str(error))
            continue
        if not cases:
            problems.append(f"{suite} holds no case")
        for case in cases:
            try:
                meta = read_meta(checkout.read(f"{suite}/{case}/meta.yaml"), ANCHOR_KEYS[handler])
                expected = yaml_list(meta["result"])
                if handler == "get_custody_groups":
                    node_id = decimal_below(meta["node_id"], 2**256)
                    count = u64_value(meta["custody_group_count"])
                    got = custody_answer(lambda: get_custody_groups(node_id, count))
                else:
                    group = u64_value(meta["custody_group"])
                    got = custody_answer(lambda: compute_columns_for_custody_group(preset, group))
            except CheckoutError as error:
                problems.append(str(error))
                continue
            except ValueError as error:
                problems.append(f"{suite}/{case}/meta.yaml: {error}")
                continue
            replayed += 1
            if got != expected:
                problems.append(f"{suite}/{case}: the transliteration gives {got}, EthLib's vector {expected}")
            if preset != "mainnet":
                continue
            name = f"consensus-specs/{case}"
            component, fields = pinned.pop(name, (None, None))
            if fields is None:
                problems.append(f"{name} is not pinned in {VECTORS.name}")
            elif name in malformed:
                problems.append(f"{name} is pinned by a row that breaks the file's schema")
            elif handler == "get_custody_groups" and (
                component != "custody_groups"
                or int.from_bytes(hex_value(fields["node_id"], 32), "big") != node_id
                or u64_value(fields["count"]) != count
                or fields.get("groups") != expected
            ):
                problems.append(f"{name} is pinned with other inputs or groups than EthLib's")
            elif handler != "get_custody_groups" and (
                component != "custody_columns"
                or u64_value(fields["group"]) != group
                or fields.get("columns") != expected
            ):
                problems.append(f"{name} is pinned with another group or columns than EthLib's")
    for name in pinned:
        problems.append(f"{name} is pinned in {VECTORS.name} but is no case of EthLib's")
    return problems, replayed


def vector_problems(vectors: list) -> list:
    """Every vector's problems (check_vector), then the file's coverage."""
    problems = []
    for number, component, fields in vectors:
        try:
            found = check_vector(component, fields)
        except (KeyError, ValueError) as error:
            found = [f"cannot read it: {error!r}"]
        problems += [f"{VECTORS.name}:{number}: {component}: {problem}" for problem in found]
    return problems + [f"{VECTORS.name}: {problem}" for problem in coverage_problems(vectors)]


def checkout_problems(root: pathlib.Path, manifest_text: str, vectors: list, allow_commit_mismatch: bool) -> tuple:
    """Everything wrong with the checkout at `root` for `manifest_text`'s pin:
    (the problems, a warning or None, and how many fingerprints, constants
    and anchor cases held, each 0 when it was not reached). The manifest and
    this script's own paths are validated first, and when either fails
    nothing in the checkout is read."""
    counts = {"fingerprints": 0, "constants": 0, "anchors": 0}
    pinned, problems = manifest_problems(manifest_text)
    problems += own_path_problems()
    if problems or pinned is None:
        return problems, None, counts
    checkout, problems, warning = open_checkout(root, pinned, allow_commit_mismatch)
    if checkout is None:
        return problems, warning, counts
    found, counts["fingerprints"] = fingerprint_problems(checkout)
    problems += found
    found, counts["constants"] = constant_problems(checkout)
    problems += found
    found, counts["anchors"] = check_anchors(checkout, vectors)
    problems += found
    return problems, warning, counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--ethlib-root", type=pathlib.Path)
    parser.add_argument(
        "--allow-commit-mismatch",
        action="store_true",
        help="only warn when --ethlib-root's HEAD is not the pinned commit; every file read "
        "still has to be its blob at the pinned commit",
    )
    parser.add_argument(
        "--fingerprints",
        action="store_true",
        help="print the fingerprint of every transliterated declaration and instance at "
        "--ethlib-root's HEAD, whose files have to be its blobs there (to pin a new commit)",
    )
    args = parser.parse_args()
    if (args.fingerprints or args.allow_commit_mismatch) and args.ethlib_root is None:
        parser.error("--fingerprints and --allow-commit-mismatch read --ethlib-root")
    if args.fingerprints and args.allow_commit_mismatch:
        parser.error("--fingerprints reads HEAD; --allow-commit-mismatch has nothing to relax")
    if args.fingerprints:
        problems = own_path_problems()
        if not problems:
            try:
                checkout = Checkout(args.ethlib_root, head_of(args.ethlib_root))
            except CheckoutError as error:
                problems.append(str(error))
        for problem in problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        if problems:
            return 1
        print(f"    # EthLib {checkout.commit}")
        failed = False
        for reference, current in every_fingerprint(checkout):
            if isinstance(current, Exception):
                print(f"ERROR: {reference}: {current}", file=sys.stderr)
                failed = True
            else:
                print(f'    "{reference}":\n        "{current}",')
        return 1 if failed else 0

    vectors = read_vectors()
    problems = vector_problems(vectors)
    manifest_text = MANIFEST.read_text()
    pinned, found = manifest_problems(manifest_text)
    problems += found
    counts = {}
    for _, component, _ in vectors:
        counts[component] = counts.get(component, 0) + 1
    if args.ethlib_root is not None:
        found, warning, held = checkout_problems(args.ethlib_root, manifest_text, vectors, args.allow_commit_mismatch)
        problems += [problem for problem in found if problem not in problems]
        if warning is not None:
            print(f"warning (--allow-commit-mismatch): {warning}", file=sys.stderr)
        print(f"anchors: {held['anchors']} consensus-specs custody vectors from EthLib replayed")
    for problem in problems:
        print(f"ERROR: {problem}", file=sys.stderr)
    summary = ", ".join(f"{count} {component}" for component, count in sorted(counts.items()))
    fingerprinted = len(PORTED) + len(PORTED_INSTANCES)
    where = (
        f"{held['fingerprints']} of {fingerprinted} transliterated declarations and instances matched "
        f"their fingerprints and {held['constants']} of {len(PINNED_CONSTANTS)} constants their "
        f"values at {args.ethlib_root}, every file read as its blob at {pinned}"
        if args.ethlib_root is not None
        else "no EthLib checkout given: fingerprints and anchors not checked"
    )
    print(f"{VECTORS.name}: {len(vectors)} vectors ({summary}) against EthLib {pinned}; {where}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
