"""Optional historical action probe. The product READ registry does not use it."""


def get_read_probe_owner_pins(runtime):
    from tools.historical_read_probe import get_read_probe_owner_pins as collect
    return collect(runtime)


def probe_read_candidate(runtime, work, proposal, *, work_binding, expected_owner_pins):
    from tools.historical_read_probe import probe_read_candidate as probe
    return probe(runtime, work, proposal, work_binding=work_binding,
                 expected_owner_pins=expected_owner_pins)
