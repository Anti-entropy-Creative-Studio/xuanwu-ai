"""Provider wire conventions shared with context compilation and independent replay."""
from xcsoa_runtime.model_provider import omlx


class LMStudioWire:
    reasoning_usage_optional = False
    @staticmethod
    def receipt_stream(receipt):
        return receipt.get('lmstudio_stream', True)

    keys = ('model', 'system_prompt', 'input', 'reasoning', 'max_output_tokens',
            'temperature', 'stream', 'store', 'integrations')

    @staticmethod
    def text_payload(config, system, text):
        return dict(model=config.instance_id, system_prompt=system,
                    input=[dict(type='text', content=text)], reasoning=config.reasoning,
                    max_output_tokens=config.max_output_tokens, temperature=config.temperature,
                    stream=getattr(config, 'lmstudio_stream', True), store=config.store, integrations=[])

    @staticmethod
    def native_view(payload):
        return payload

    @staticmethod
    def with_context(payload, system, text, image=None):
        inputs = [dict(type='text', content=text)]
        if image is not None:
            inputs.append(dict(type='image', data_url=image['data_url']))
        return dict(payload, system_prompt=system, input=inputs)

    @classmethod
    def restore_request(cls, payload, system, text, image):
        return cls.with_context({key: payload[key] for key in cls.keys}, system, text, image)

    @staticmethod
    def append_image(payload, part):
        payload['input'].append(part)

    @staticmethod
    def expected_stream(native_stream):
        return native_stream

    @staticmethod
    def declared_instance(receipt):
        return receipt.get('model')


class OMLXWire:
    reasoning_usage_optional = True

    @staticmethod
    def receipt_stream(receipt):
        return True

    text_payload = staticmethod(omlx.chat_payload)
    with_context = staticmethod(omlx.with_context)
    native_view = staticmethod(omlx.native_view)
    restore_request = staticmethod(omlx.with_context)
    append_image = staticmethod(omlx.append_image)

    @staticmethod
    def expected_stream(native_stream):
        # The normalized view uses the parser's event representation for both wire modes.
        return True

    @staticmethod
    def declared_instance(receipt):
        declared = receipt.get('declared_response_model')
        if not declared or declared not in (receipt.get('model'), receipt.get('definition')):
            raise ValueError('BACKEND_IDENTITY_OVERCLAIM')
        return declared


WIRES = {'lmstudio-native-mlx': LMStudioWire, 'local-compatible': LMStudioWire, 'omlx': OMLXWire}


def configured_wire(backend):
    # The protocol field is absent in archived native receipts.
    if backend is None:
        return LMStudioWire
    try:
        return WIRES[backend]
    except (KeyError, TypeError):
        raise ValueError('MODEL_CONFIG_UNSUPPORTED_BACKEND') from None


def payload_wire(payload):
    """Persisted artifacts predate adapter IDs. The two envelope schemas are disjoint."""
    return OMLXWire if isinstance(payload, dict) and 'messages' in payload else LMStudioWire
