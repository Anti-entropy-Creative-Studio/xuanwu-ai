class AdmissionError(ValueError):
    pass


class ProtocolError(ValueError):
    """A model response cannot be consumed by the current decision protocol."""
