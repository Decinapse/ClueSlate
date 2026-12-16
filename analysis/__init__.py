"""Analysis layer: analyzers, correlation, timeline, pipeline.

``ANALYZERS`` is the registry the pipeline (and UI) iterate over.
Import analyzers lazily so a missing optional dependency never breaks the
whole package.
"""

from __future__ import annotations

from analysis.base import Analyzer, AnalyzerContext, Finding  # re-export


def _load_analyzers() -> list[Analyzer]:
    from analysis.file_meta import FileMetaScan
    from analysis.evtx_scan import EvtxScan
    from analysis.registry_scan import RegistryScan
    from analysis.browser_scan import BrowserScan
    from analysis.network_scan import NetworkScan
    from analysis.memory_scan import MemoryScan
    from analysis.correlation import Correlate

    return [
        FileMetaScan(),
        EvtxScan(),
        RegistryScan(),
        BrowserScan(),
        NetworkScan(),
        MemoryScan(),
        Correlate(),
    ]


ANALYZERS: list[Analyzer] = _load_analyzers()
BY_NAME: dict[str, Analyzer] = {a.name: a for a in ANALYZERS}


def analyzer_for(kind: str) -> Analyzer | None:
    """Quick kind -> primary analyzer lookup (used by UI hints)."""
    return {
        "evtx": BY_NAME["evtx_scan"],
        "registry_hive": BY_NAME["registry_scan"],
        "pcap": BY_NAME["network_scan"],
        "memory": BY_NAME["memory_scan"],
    }.get(kind)


__all__ = ["ANALYZERS", "BY_NAME", "Analyzer", "AnalyzerContext", "Finding",
           "analyzer_for"]