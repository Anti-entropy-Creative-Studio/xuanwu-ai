"""Fixed Human/operator CI02B-R2 entry; four pins do not authenticate themselves.

Imports, decorators, metaclasses and ctypes initialization use a finite trusted
outer runtime. Its startup authenticity is an external Human/Executor premise.
The synchronous constructor has no proved hard duration bound. The 30-second
window limits direct-W observation when control is available, not OS lifetime.
No result here establishes causal success, inner consumption, or A4 acceptance.
"""
import contextlib
import dataclasses
import errno
import hashlib
from xcsoa_runtime.platform.file_lock_compat import get_fd_flags_compat
import json
import os
import stat
import subprocess
import sys
import threading
import time
import types

_SOURCE_ROOT = os.path.join(os.path.expanduser('~'), 'Developer/feishu-local-ai-implementation')
_DISTRIBUTION_ROOT = os.path.join(os.path.expanduser('~'), 'Developer/feishu-local-ai/qualification-execution/CI02B-R2-DISTRIBUTION-20261004T124109Z')
_AUTHORITY_ROOT = os.path.join(os.path.expanduser('~'), 'Developer/feishu-local-ai/qualification-execution/CI02B-R2-AUTHORITY-20261004T124109Z')
_EVIDENCE_ROOT = os.path.join(os.path.expanduser('~'), 'Developer/feishu-local-ai/qualification-execution/CI02B-R2-INVOKER-EVIDENCE-20261004T124109Z')
_CWD = '/private/tmp/CAUSAL-PROBE-CI01-20261004-P01'
_CWD_LEAF = 'CAUSAL-PROBE-CI01-20261004-P01'
_PYTHON = '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9'
_PLATFORM = ('Darwin', '25.3.0', 'arm64')
_PYTHON_SHA256 = '271143990bc83af0fb2404a255038f5faafb96df1584ed7f085e5018c0f33ffb'
_FRAMEWORK = '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/Python3'
_FRAMEWORK_SHA256 = 'e631cdd2553d2c52fa9df3da34b7b751a47369428da9ef2b7625de0085c74ffe'
_ENVIRONMENT = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'TZ': 'UTC', '__CF_USER_TEXT_ENCODING': '0x1F5:0x0:0x0'}
_CAMPAIGN = '338892d4-1c3c-405d-aa91-b51607a9653e'
_CONTRACT = '44a76d7b64a5d90384c2893a24c0c26428c1bcf6c2ca9956ca826e6cd3c4fbab'
_H_TRUST = '9909bda8f03849bc4f53ae7f8d20b0853609acd85d17388dae33b96dd6f18ee5'
_DISTRIBUTION_IDENTITY = 'a041853e01797528312a6c56c297422f45c97a6c3c26ba1b220bfefbaa4d780c'
_PRIOR_REVIEW = 'c647c063efc90f0213f6d3a11ddecad392c3452db11a5b30f30283427b29fa13'
_INPUT_NAMES = ('IMPLEMENTATION_BINDING.json', 'HUMAN_EXECUTION_DECISION.txt')
_OUTPUT_NAMES = ('OUTER_INTENT.json', 'OUTER_RESULT.json')
_OBSERVATION_NS = 30_000_000_000
_WAIT_CAP = 601
_SLEEP_NS = 50_000_000
_EVIDENCE_CAP = 65536
# Fixed literal tables are populated only when authoring this new candidate.
_HELPERS = (('ci02_source_binding', 'xcsoa_runtime/supervision/ci02_source_binding.py', 14853, '6b2c6e405aa15dceec4f5ebbcd0ee6434efdf3fd374ff002b163d3620fce8e8d'), ('ci02_native_identity', 'xcsoa_runtime/supervision/ci02_native_identity.py', 7050, '740dc8ceb464bf70d4955e7796dbe5b350deb6ac45eef1b0c10ab12467a00993'), ('ci02_process_control', 'xcsoa_runtime/supervision/ci02_process_control.py', 52332, '555ed8d27f4dc34bbcf66f28c87109dcfc8027b4de2bd944dbb7483c5499c207'), ('ci02_runtime_gate', 'xcsoa_runtime/supervision/ci02_runtime_gate.py', 20984, '81d56a1f2b5ccd6f985cebcadb9f69e9f10ea3fdc335d8ebdd182aaf340961f7'), ('ci02_watchdog', 'xcsoa_runtime/supervision/ci02_watchdog.py', 17696, '48d5b82000f32821b113d7dcdf31422e1e4638d4e32ebd1590b7acb3fa19cc87'), ('ci02_launcher', 'xcsoa_runtime/supervision/ci02_launcher.py', 13302, '789970e466a0d9bbdca5439ee1534de268ccf6a82af264a879b6aad3fd4391b5'), ('_ci02_outer_m01.policy', 'xcsoa_m01/policy.py', 3459, '51d433b97f469a20d0fb95748698d1580415ffd8c491cb8d4b0d961693ee4a38'), ('_ci02_outer_m01.files', 'xcsoa_m01/files.py', 6884, 'c3d0227bb4b9418a98fd09015d9fb5bb9a128f2023facd49e8812e30967da7b7'))
_DISTRIBUTION = (('CI02_EXECUTION_ENVELOPE_R2.json', 22102, 'cedeb96980c2ae12f0952596a26661e02663bc0793f68f179369d66c9f88f6a0'), ('DISTRIBUTION_PROVENANCE.json', 9901, '9edde252709681d71a2bcd299110922c7d38d80ba06f0e37a06a48d65d8e3f55'), ('PAYLOAD_MANIFEST.json', 2973, 'a3648b096ed88a33c989f748c100a89a5e7304a9b24d943cd3442c52495928b8'), ('candidate/ci02_launcher.py', 13302, '789970e466a0d9bbdca5439ee1534de268ccf6a82af264a879b6aad3fd4391b5'), ('candidate/ci02_native_identity.py', 7050, '740dc8ceb464bf70d4955e7796dbe5b350deb6ac45eef1b0c10ab12467a00993'), ('candidate/ci02_probe.py', 16711, '5cf653a7336fef63f3b54fff59bcfa000e1105725c62559a30aea54c3c2cd5d1'), ('candidate/ci02_process_control.py', 52332, '555ed8d27f4dc34bbcf66f28c87109dcfc8027b4de2bd944dbb7483c5499c207'), ('candidate/ci02_runtime_gate.py', 20984, '81d56a1f2b5ccd6f985cebcadb9f69e9f10ea3fdc335d8ebdd182aaf340961f7'), ('candidate/ci02_source_binding.py', 14853, '6b2c6e405aa15dceec4f5ebbcd0ee6434efdf3fd374ff002b163d3620fce8e8d'), ('candidate/ci02_watchdog.py', 17696, '48d5b82000f32821b113d7dcdf31422e1e4638d4e32ebd1590b7acb3fa19cc87'), ('candidate/policies/C.sb', 82137, 'c3c49ae230d1d6cfa197f30f0a919efb75e3d90dfccb3c7e56d6fd7a51e5e457'), ('candidate/policies/S.sb', 81589, '2b560df6dcd44eada07492fa28c81d85d70bf2b22a56630929d8dc136c8abe61'), ('candidate/policies/W.sb', 82643, '2792a0b3fe9d76148648fa78c2b339a6efb8000bd33e30fda516251cf0bae90e'), ('candidate/runtime_profiles.json', 433524, '77379ee301f4049f77f867651e1130cfe6c447cef31b9c373e7111b17e9557fe'), ('runtime_inputs/C_ARGV.json', 2686, '1d6def03b334a5dceaa1b4f0ba7183c88f29e95e2c15393ce4d0094ce46f49c4'), ('runtime_inputs/C_BOOTSTRAP.py.txt', 2501, '00d0324560822d63ddc7411c029ac7e921b9b91b1735a58950ec8080f5ca89a0'), ('runtime_inputs/C_BUNDLE.json', 844539, 'd75eefe46c7963ff27f61394a387949a9c712cff33e1c7c47e043d1166aa8fce'), ('runtime_inputs/FIXED_CONFIG.json', 17990, '8a9239c05453bf9a775e55b7ddb8fdfdb708b569316b1263365505c25e5de897'), ('runtime_inputs/RUNTIME_PROFILE.json', 433524, '77379ee301f4049f77f867651e1130cfe6c447cef31b9c373e7111b17e9557fe'), ('runtime_inputs/S_ARGV.json', 4753, '21d3daa5831a30141220aaa734791ef59eda0d06d12bf7a0663151cce0b56221'), ('runtime_inputs/S_BOOTSTRAP.py.txt', 4543, 'bb75361449df7e1b318e77bd9e8862ac35e3af4472ad0b559b7e2fe3584464d0'), ('runtime_inputs/S_BUNDLE.json', 838340, '8157f660b7df19f1de14466b6c43a6eba0796863b248324688e9e4d5ec21e769'), ('runtime_inputs/W_ARGV.json', 2747, '9d775a7f96e1dc47b6eb1a574490a08744f6da4f6e083c6bb6aaa448d1083d8c'), ('runtime_inputs/W_BOOTSTRAP.py.txt', 2556, 'cd2e1903c76a7198aad97a83327d47c81a35be7303da2d8cd70853e03679f23c'), ('runtime_inputs/W_BUNDLE.json', 866374, '7646b67f7850e34a8aa5115b5ad329f67d3784d61339f9237daea461659ef81e'))
_CANONICAL_SOURCES = (('ops/ci02_distribution.py', 25145, 'e37d66dabdcbae6d62afc34ad68fe022919a74a65d1f9c883b1992baecfcf516'), ('tests/ci02_probe.py', 16711, '5cf653a7336fef63f3b54fff59bcfa000e1105725c62559a30aea54c3c2cd5d1'), ('tests/fixtures/ci02b_r2/policies/C.sb', 82137, 'c3c49ae230d1d6cfa197f30f0a919efb75e3d90dfccb3c7e56d6fd7a51e5e457'), ('tests/fixtures/ci02b_r2/policies/S.sb', 81589, '2b560df6dcd44eada07492fa28c81d85d70bf2b22a56630929d8dc136c8abe61'), ('tests/fixtures/ci02b_r2/policies/W.sb', 82643, '2792a0b3fe9d76148648fa78c2b339a6efb8000bd33e30fda516251cf0bae90e'), ('tests/fixtures/ci02b_r2/runtime_profiles.json', 433524, '77379ee301f4049f77f867651e1130cfe6c447cef31b9c373e7111b17e9557fe'), ('tests/test_ci02_distribution.py', 18170, '6c42a3124c9f99ca9423ebc5803bdd5df0c58cf6d63347d7611b355fdcf2286b'), ('tests/test_ci02_supervision_contract.py', 20167, 'e5b8e7e6e86571aa1b5d95af568036bb16a5e8c72b12c4447123fca4e3e5486b'), ('xcsoa_runtime/supervision/OWNER_PLACEMENT.md', 7659, '3d4b35f0b2b840a4d9bb20ca183475746780aaa0e9d9842f04add9a7873185c8'), ('xcsoa_runtime/supervision/ci02_launcher.py', 13302, '789970e466a0d9bbdca5439ee1534de268ccf6a82af264a879b6aad3fd4391b5'), ('xcsoa_runtime/supervision/ci02_native_identity.py', 7050, '740dc8ceb464bf70d4955e7796dbe5b350deb6ac45eef1b0c10ab12467a00993'), ('xcsoa_runtime/supervision/ci02_process_control.py', 52332, '555ed8d27f4dc34bbcf66f28c87109dcfc8027b4de2bd944dbb7483c5499c207'), ('xcsoa_runtime/supervision/ci02_runtime_gate.py', 20984, '81d56a1f2b5ccd6f985cebcadb9f69e9f10ea3fdc335d8ebdd182aaf340961f7'), ('xcsoa_runtime/supervision/ci02_source_binding.py', 14853, '6b2c6e405aa15dceec4f5ebbcd0ee6434efdf3fd374ff002b163d3620fce8e8d'), ('xcsoa_runtime/supervision/ci02_watchdog.py', 17696, '48d5b82000f32821b113d7dcdf31422e1e4638d4e32ebd1590b7acb3fa19cc87'))
_OUTER_RUNTIME = {'basis': 'FINITE_TRUSTED_OUTER_DEFINITION_LOAD_NOT_W_PROFILE', 'builtins': ['_abc', '_ast', '_codecs', '_collections', '_functools', '_imp', '_io', '_locale', '_operator', '_signal', '_sre', '_stat', '_thread', '_warnings', '_weakref', 'builtins', 'errno', 'itertools', 'marshal', 'posix', 'pwd', 'sys', 'time'], 'environment': {'LANG': 'C.UTF-8', 'PATH': '/usr/bin:/bin', 'TZ': 'UTC', '__CF_USER_TEXT_ENCODING': '0x1F5:0x0:0x0'}, 'files': [{'bytes': 202384, 'module': '_blake2', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/_blake2.cpython-39-darwin.so', 'sha256': '7665810fd702f86914018033cafbc308a549e97e0e93f55abf8d153bc8bcea51'}, {'bytes': 29377, 'module': '_collections_abc', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/_collections_abc.py', 'sha256': 'b48bf9fb41a1712a7e179c095d6dc871d84c5da2f651d35e91cc4a7c230ce60f'}, {'bytes': 312240, 'module': '_ctypes', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/_ctypes.cpython-39-darwin.so', 'sha256': 'feb2ed13977efac92a5acb94f3f0ac3d1be0fdae198ac3aa279a73a95899832d'}, {'bytes': 172560, 'module': '_hashlib', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/_hashlib.cpython-39-darwin.so', 'sha256': 'd00d130c7b21fa32ccee05b92101e37e90d03b4c42e8fe70c3cbdbfdcc952652'}, {'bytes': 151024, 'module': '_heapq', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/_heapq.cpython-39-darwin.so', 'sha256': '18e2e2eb9d11dfe34c917746b89b7282385d4e7f330ae4a74c0aaae9d74ed953'}, {'bytes': 171456, 'module': '_json', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/_json.cpython-39-darwin.so', 'sha256': 'c58b42e5f17b731e978f8cb6b52a8dafe7b86899f3f1e5a6d137ee16e516ccf8'}, {'bytes': 134720, 'module': '_opcode', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/_opcode.cpython-39-darwin.so', 'sha256': 'fb9ae515139293674c48faead60c10ba7fd46e2af7b95ec4b70e3ca9913de872'}, {'bytes': 137888, 'module': '_posixsubprocess', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/_posixsubprocess.cpython-39-darwin.so', 'sha256': '5ede8dd79d20cdef51a235d7c347818a370ba0c5cdcdf7794509fae56af1bde2'}, {'bytes': 251504, 'module': '_sha3', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/_sha3.cpython-39-darwin.so', 'sha256': '2e01bc123b530bf7202516f8cd4aa8970ae32892f46e562b47a33202b49ed559'}, {'bytes': 241568, 'module': '_socket', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/_socket.cpython-39-darwin.so', 'sha256': 'df8287516ce5e20024705aea7ec556957f9188aa8b16b43335956c7c991c04a6'}, {'bytes': 172976, 'module': '_struct', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/_struct.cpython-39-darwin.so', 'sha256': '7da6222bd2a4a4e41adc3cb7a66a5889b45712152c7fc65d51850e0bb4286b4b'}, {'bytes': 5817, 'module': '_weakrefset', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/_weakrefset.py', 'sha256': '07f242a104934c6a6269ea0db05c15ad8059600b5ddff79e92fcc0118ce37491'}, {'bytes': 4920, 'module': 'abc', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/abc.py', 'sha256': '937d73a33adba6b015171e0e2670ec4ddfe155e36f9ab4bf711853d3b7df6419'}, {'bytes': 206512, 'module': 'array', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/array.cpython-39-darwin.so', 'sha256': '0ace44b62bf14245bacb6ce97f9c9ba0862e3c79dcc785a3efa3472a6aafc26e'}, {'bytes': 56179, 'module': 'ast', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/ast.py', 'sha256': '4585b867dd51b2b500fdaa7eaf8fc85066596f49f35f2e07c98991171b0afa79'}, {'bytes': 19861, 'module': 'base64', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/base64.py', 'sha256': 'e711173099429960173cf5efce4227fa6f6fac7a078eca7daee2fd4eae378e8c'}, {'bytes': 169376, 'module': 'binascii', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/binascii.cpython-39-darwin.so', 'sha256': '52c8bbc0539e01688bf94a4d7d3dfbeae5e4d0bc21c8350429e8ccc4c168235a'}, {'bytes': 36673, 'module': 'codecs', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/codecs.py', 'sha256': '8c88dc3fa4a2b85759c8c5394dce9c0a5248e99ea85fc57f42d7372da0e69256'}, {'bytes': 49819, 'module': 'collections', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/collections/__init__.py', 'sha256': '0521f8084998b03f29317872a35531adea4708b32b0ebd4cfdf8e178a93dba76'}, {'bytes': 185, 'module': 'collections.abc', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/collections/abc.py', 'sha256': '48b5761c03a85a6ce56f5cdbded1c909133da568f3c61369cff128118706f35f'}, {'bytes': 23676, 'module': 'contextlib', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/contextlib.py', 'sha256': 'dd570a85645667f767f4733e90801e77d3f8980a71fe6341255e8336de1a583b'}, {'bytes': 8661, 'module': 'copy', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/copy.py', 'sha256': '1c99e51667586e771eb051f9072471afd6094dca69b558d352b5dc13bfed6b71'}, {'bytes': 7274, 'module': 'copyreg', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/copyreg.py', 'sha256': '55c1fa8ee6e89eb8645441d5fc1e215c5ec95d8fce218107d3f9d9e25ca31a2d'}, {'bytes': 17667, 'module': 'ctypes', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/ctypes/__init__.py', 'sha256': 'b61f8ca06c08d02bbd09eeb7f72a5af5fac78e7303475aad7cde65f4856896aa'}, {'bytes': 2000, 'module': 'ctypes._endian', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/ctypes/_endian.py', 'sha256': '4c9944875236d4227e8fd80ca0439417870ef387a532403393da91bf7ff67e16'}, {'bytes': 49504, 'module': 'dataclasses', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/dataclasses.py', 'sha256': '100d5daf6285d6b756794d3405174c79eec136bda24d65114d28dde569618250'}, {'bytes': 20570, 'module': 'dis', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/dis.py', 'sha256': '12f8cf82811f5dda498fa3c4852af458d1a4915ccf779b4badad08407b8e15e9'}, {'bytes': 5802, 'module': 'encodings', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/encodings/__init__.py', 'sha256': '4776cea7e37975dbfcb71198a22e16af3ac78e6f4337b59ce0631c7e0cc1430a'}, {'bytes': 15677, 'module': 'encodings.aliases', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/encodings/aliases.py', 'sha256': '6fdcc49ba23a0203ae6cf28e608f8e6297d7c4d77d52e651db3cb49b9564c6d2'}, {'bytes': 34564, 'module': 'encodings.cp437', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/encodings/cp437.py', 'sha256': '5c2a5015cd36cf7f561269f33dec4c323093d3d88b0673969accdabdcb9ce2cb'}, {'bytes': 1264, 'module': 'encodings.latin_1', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/encodings/latin_1.py', 'sha256': 'b75503e532a27c636477396c855209ff5f3036536d2a4bede0a576c89382b60c'}, {'bytes': 1005, 'module': 'encodings.utf_8', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/encodings/utf_8.py', 'sha256': 'ba0cac060269583523ca9506473a755203037c57d466a11aa89a30a5f6756f3d'}, {'bytes': 39440, 'module': 'enum', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/enum.py', 'sha256': '1fbc8192d68b50b55169e391ef02ade61be803e61665ca65de1c43051d6b7b10'}, {'bytes': 135824, 'module': 'fcntl', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/fcntl.cpython-39-darwin.so', 'sha256': 'd5facab29f92b41c84648eb80e90af08b3031b02d4102098d7ac97de6590feeb'}, {'bytes': 6004, 'module': 'fnmatch', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/fnmatch.py', 'sha256': '10aac42dbd125cb1bf952c9528e43511671d5756616c0f75f6a8f527ac936fc7'}, {'bytes': 37491, 'module': 'functools', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/functools.py', 'sha256': '7bddb80d53e7e9b0bf0d0527b8957911ca9aa3fa931f75525f122b1dc09504a5'}, {'bytes': 4975, 'module': 'genericpath', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/genericpath.py', 'sha256': '9d58ad64056a89f12258a62596c2073cd9e52b459dde152f710edc0cffcd865b'}, {'bytes': 136224, 'module': 'grp', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/grp.cpython-39-darwin.so', 'sha256': '11b97b7ca48d2ac5cac4f61b333e8e3fd98f79a0575b3a8252a490259feadcc5'}, {'bytes': 10010, 'module': 'hashlib', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/hashlib.py', 'sha256': 'a25e6f24d6ae5b5205844e2717f3d6dbeda005c1afeaf4d450b4f2c363a3d34a'}, {'bytes': 22877, 'module': 'heapq', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/heapq.py', 'sha256': '0351667ed3afd3310ebd353526824d6f6f34d641ef0a785552c6893b7f95fdf3'}, {'bytes': 6061, 'module': 'importlib', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/importlib/__init__.py', 'sha256': '45421c08a03062ba41e37e484cb0e4d8474be13c2a34806cb5b63c9edcb94a10'}, {'bytes': 844, 'module': 'importlib.machinery', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/importlib/machinery.py', 'sha256': 'd8675d9b5553ae4ce0a01005bc47a199b9167ef2c4217a4bbda8f457170aae8b'}, {'bytes': 118883, 'module': 'inspect', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/inspect.py', 'sha256': '31c6e49ba7d231e2ea7e9d989bba231ddcba90cc0a32df7a328d84f1d165ff75'}, {'bytes': 3541, 'module': 'io', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/io.py', 'sha256': '01907eff5e1a17d37e967b4d6d1bd2230e03d30f56cc1a1384a14dd77be5ff60'}, {'bytes': 14017, 'module': 'json', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/json/__init__.py', 'sha256': '332fabb72a4a1ed02c9207a7619ab339dac8f0b6862e16f6499147121b302a27'}, {'bytes': 12472, 'module': 'json.decoder', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/json/decoder.py', 'sha256': '079f7a25863c18fc9a9abc59735d684535b9deaafc08acda416997784b78e9c5'}, {'bytes': 16072, 'module': 'json.encoder', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/json/encoder.py', 'sha256': 'cdb1eb54c453f672c56caf00c02ace80c97fb48121c4af734b7c4123ceb1fb3d'}, {'bytes': 2425, 'module': 'json.scanner', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/json/scanner.py', 'sha256': '8604d9d03786d0d509abb49e9f069337278ea988c244069ae8ca2c89acc2cb08'}, {'bytes': 1047, 'module': 'keyword', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/keyword.py', 'sha256': '22997a4c432a03c3ec9b91d0c20be3d59648fd22c6f1251c6d071fd3f32b7308'}, {'bytes': 6017, 'module': 'linecache', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/linecache.py', 'sha256': '17ea8edf10e81e889e54c46678055fdbf307cc9b553afde57d878e8b383da36d'}, {'bytes': 205616, 'module': 'math', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/math.cpython-39-darwin.so', 'sha256': 'e7c5f11c2c1efbf3f902beb9c95d665dd09f3cc53b85d6ae552a6a454151c94b'}, {'bytes': 27734, 'module': 'ntpath', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/ntpath.py', 'sha256': 'd4dad66e55873f0649884f723271da7ab3efb6b7ffc55c02f6d231d377552950'}, {'bytes': 5660, 'module': 'opcode', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/opcode.py', 'sha256': '51704446c56af48ba80718ec157f073f8032605e65c6a1988433621405945b76'}, {'bytes': 10711, 'module': 'operator', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/operator.py', 'sha256': 'eb0193353c7be76c92fc55123129b2f4cc92ab27fbcfedb140f2404c8774b63d'}, {'bytes': 39404, 'module': 'os', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/os.py', 'sha256': '8dbe2d2e9f228747cacbbcc6758721e794b652e5c22b6224cb07e303ebbc620d'}, {'bytes': 15627, 'module': 'os.path', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/posixpath.py', 'sha256': 'f1b267bec4f8d29b2aadf21d019bf6e0935ab1c2c6c9ec0981cb7c54191be986'}, {'bytes': 53285, 'module': 'pathlib', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/pathlib.py', 'sha256': '6b33d2d55c09aa9c607a528003ed8fe154894afaa977ec554e0a858240412b72'}, {'bytes': 15627, 'module': 'posixpath', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/posixpath.py', 'sha256': 'f1b267bec4f8d29b2aadf21d019bf6e0935ab1c2c6c9ec0981cb7c54191be986'}, {'bytes': 15861, 'module': 're', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/re.py', 'sha256': '4326ef93e3cf336c06523426187dce705c12f9fdc0a562a7cd00ab1739b14c2d'}, {'bytes': 5267, 'module': 'reprlib', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/reprlib.py', 'sha256': 'dc786fbc528e10bc6ea3c1fa84e4178e85c4f3c9b937a4b191546aec317e9cb9'}, {'bytes': 171856, 'module': 'select', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/lib-dynload/select.cpython-39-darwin.so', 'sha256': '14ad18e0c567a121611eab0d67cabf2e2e485c7238f3e4c81ee9c98cff675671'}, {'bytes': 19536, 'module': 'selectors', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/selectors.py', 'sha256': 'b16e673c110fd6a362414308ef73ffc3c15125c87361333b309791735931040d'}, {'bytes': 2273, 'module': 'signal', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/signal.py', 'sha256': '4ebf461c99cf469e2ac22f6076040c6d16eeef0130a42a13a6ff7fe6cbe4ae6a'}, {'bytes': 36609, 'module': 'socket', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/socket.py', 'sha256': 'f8db5ac96dcb251ce1678fcbb64e56b263c37c1e563cde6191266bbf0ba7f766'}, {'bytes': 26695, 'module': 'sre_compile', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/sre_compile.py', 'sha256': 'b56ae9cd5b1e4e73ca4a6a726c46f5c95e164ca89c0271cc9fcb96e22a464c12'}, {'bytes': 7154, 'module': 'sre_constants', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/sre_constants.py', 'sha256': '476cd69325e5ec4fd85a539e8422a1e7c7427b3a2f4803568179d774e0a23d86'}, {'bytes': 40230, 'module': 'sre_parse', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/sre_parse.py', 'sha256': '9aeaff031db4e88971874d8858ab0e220d6e3b2a7ffe1d10d024feb0c1cb7f80'}, {'bytes': 5485, 'module': 'stat', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/stat.py', 'sha256': '052af0327eae6941b69b05c088b3e748f79995635f80ac4cc7125eb333eb4c77'}, {'bytes': 257, 'module': 'struct', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/struct.py', 'sha256': '9c231f9497caf513a22dee8f790b07f969b0e45854a0bdd6dd84b492e08c2856'}, {'bytes': 82644, 'module': 'subprocess', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/subprocess.py', 'sha256': 'd2f73c7128a3931f74411b46352146ba85322a8dc8f12a721d4801dc43d9766e'}, {'bytes': 52933, 'module': 'threading', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/threading.py', 'sha256': '576085b4d09b488133e900bcdc821da005d3f117dd3595cf8c392dc5285729f2'}, {'bytes': 2368, 'module': 'token', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/token.py', 'sha256': 'ab560a77c64094e898048757f3c62a72de40413a78f6c42f4988338a24afa6d8'}, {'bytes': 25841, 'module': 'tokenize', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/tokenize.py', 'sha256': 'cdd8daa337a82b515b500b41c102ce315e35d566fa6f086158d9754d57da1a62'}, {'bytes': 9746, 'module': 'types', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/types.py', 'sha256': '77013cfc8b37c89003df8080ad3ddddae28232edd90b6434b33f3f108f0a7ada'}, {'bytes': 7, 'module': 'urllib', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/urllib/__init__.py', 'sha256': 'c8204cfd372ee45f79cb744ed0565bc8d486716115a546f48477c0719b8a6bb9'}, {'bytes': 42353, 'module': 'urllib.parse', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/urllib/parse.py', 'sha256': 'e2433f6bda355439360d95255459e23fbd338cbfe12eb14ef28794c512cf5408'}, {'bytes': 19688, 'module': 'warnings', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/warnings.py', 'sha256': 'b8e7748e4c67eb65cea5d3b3bd888d245771c0ebe63117f747189a55a9b622db'}, {'bytes': 21244, 'module': 'weakref', 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/weakref.py', 'sha256': '27825b396816ac697c7a635b1396dd3749d376e3e16965dc9c3f25f47a67b423'}], 'flags': ['-I', '-S', '-B'], 'frozen': ['_frozen_importlib', '_frozen_importlib_external', 'importlib._bootstrap', 'importlib._bootstrap_external', 'zipimport'], 'images': [{'bytes': 102352, 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9', 'sha256': '271143990bc83af0fb2404a255038f5faafb96df1584ed7f085e5018c0f33ffb'}, {'bytes': 5864880, 'path': '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/Python3', 'sha256': 'e631cdd2553d2c52fa9df3da34b7b751a47369428da9ef2b7625de0085c74ffe'}], 'initialization_limits': 'stdlib imports, decorators, metaclasses and native-extension initialization execute; no target entrypoint or native provider constructor called', 'startup_authenticity': 'EXTERNAL_HUMAN_EXECUTOR_PRECONDITION'}


@dataclasses.dataclass(frozen=True)
class InvocationPins:
    implementation_binding_sha256: str
    human_execution_decision_sha256: str
    review_wire_sha256: str
    grant_wire_sha256: str


class InvokerBlocked(RuntimeError):
    """Terminal stage classification, without repair or retry."""


class _OwnedWProcess(subprocess.Popen):
    """Only the explicit direct-W raw wait can reap this handle."""
    def __del__(self):
        pass

    def _internal_poll(self, *args, **kwargs):
        raise InvokerBlocked('IMPLICIT_W_REAP_FORBIDDEN')

    def _try_wait(self, *args, **kwargs):
        raise InvokerBlocked('IMPLICIT_W_REAP_FORBIDDEN')


def _parse_pins(argv):
    if len(argv) != 4 or any(type(v) is not str or len(v) != 64 or
                            any(c not in '0123456789abcdef' for c in v) for v in argv):
        raise InvokerBlocked('EXACT_FOUR_LOWERCASE_DIGEST_PINS_REQUIRED')
    return InvocationPins(*argv)


def _load_primitives():
    """Seed-check all eight retained buffers before whole-module evaluation.

    This finite bootstrap cannot circularly use the helpers it authenticates.
    No import cache, extracted function, initializer, or source rewrite is used.
    """
    keys = tuple(row[0] for row in _HELPERS) + ('_ci02_outer_m01',)
    if any(key in sys.modules for key in keys):
        raise InvokerBlocked('DECLARED_MODULE_KEY_COLLISION')
    retained = []
    for key, relative, length, digest in _HELPERS:
        path = _SOURCE_ROOT + '/' + relative
        directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        source = None
        try:
            for component in path.split('/')[1:-1]:
                nxt = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
                try:
                    held = os.fstat(nxt)
                    named = os.stat(component, dir_fd=directory, follow_symlinks=False)
                    if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino) or held.st_uid not in (0, os.getuid()) or held.st_mode & 0o022:
                        raise InvokerBlocked('HELPER_PARENT_IDENTITY_OWNER_MODE')
                except BaseException:
                    os.close(nxt)
                    raise
                os.close(directory)
                directory = nxt
            source = os.open(path.split('/')[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            before = os.fstat(source)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size != length or length > 1048576 or before.st_uid != os.getuid() or before.st_mode & 0o022:
                raise InvokerBlocked('HELPER_SOURCE_TYPE_SIZE_OWNER_MODE')
            chunks, total = [], 0
            while total <= length:
                chunk = os.read(source, min(65536, length + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            wire = b''.join(chunks)
            after = os.fstat(source)
            stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_nlink, s.st_uid, s.st_mode)
            named = os.stat(path.split('/')[-1], dir_fd=directory, follow_symlinks=False)
            if stamp(before) != stamp(after) or stamp(after) != stamp(named) or len(wire) != length or hashlib.sha256(wire).hexdigest() != digest:
                raise InvokerBlocked('HELPER_SOURCE_PIN_OR_STAMP')
            retained.append((key, path, wire))
        finally:
            if source is not None:
                os.close(source)
            os.close(directory)
    # Recheck collisions after reads, before any evaluation.
    if any(key in sys.modules for key in keys):
        raise InvokerBlocked('DECLARED_MODULE_KEY_COLLISION')
    for key, path, wire in retained:
        if key == '_ci02_outer_m01.policy':
            package = types.ModuleType('_ci02_outer_m01')
            package.__path__ = []
            package.__package__ = '_ci02_outer_m01'
            sys.modules['_ci02_outer_m01'] = package
        module = types.ModuleType(key)
        module.__file__ = path
        module.__package__ = key.rpartition('.')[0]
        sys.modules[key] = module
        try:
            exec(compile(wire, path, 'exec', dont_inherit=True), module.__dict__)
        except BaseException as exc:
            raise InvokerBlocked('HELPER_DEFINITION_LOAD:' + key) from exc
        if key.startswith('_ci02_outer_m01.'):
            setattr(sys.modules['_ci02_outer_m01'], key.rsplit('.', 1)[1], module)
    return types.SimpleNamespace(sb=sys.modules['ci02_source_binding'],
                                 launcher=sys.modules['ci02_launcher'],
                                 control=sys.modules['ci02_process_control'],
                                 files=sys.modules['_ci02_outer_m01.files'],
                                 policy=sys.modules['_ci02_outer_m01.policy'])


def _reserve_fd_slots(state):
    for fd in (0, 1, 2):
        get_fd_flags_compat(fd)
    for fd in (3, 4):
        try:
            get_fd_flags_compat(fd)
        except OSError as exc:
            if exc.errno != errno.EBADF:
                raise InvokerBlocked('FD_SLOT_CHECK_FAILED') from exc
        else:
            raise InvokerBlocked('FD_SLOT_OCCUPIED')
    for target in (3, 4):
        fd = os.open('/dev/null', os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        state['owned_fds'].append(fd)
        held, named = os.fstat(fd), os.stat('/dev/null', follow_symlinks=False)
        if fd != target or not stat.S_ISCHR(held.st_mode) or (held.st_dev, held.st_ino, held.st_rdev) != (named.st_dev, named.st_ino, named.st_rdev):
            raise InvokerBlocked('DEVNULL_RESERVATION_IDENTITY')
    state['fd_slots_reserved'] = True


def _preflight_bound_inputs(p, pins, state):
    """Retain finite fixed inputs; repeat read checks before the sole attempt.

    Externally authenticated pins select bytes, never create Human approval.
    Current Git/worktree evidence is supplied by the separate Executor preflight.
    """
    if sys.platform != 'darwin' or (os.uname().sysname, os.uname().release, os.uname().machine) != _PLATFORM or sys.executable != _PYTHON or sys.version_info[:2] != (3, 9) or sys.flags.optimize != 0 or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and sys.flags.ignore_environment and sys.flags.no_user_site) or threading.active_count() != 1 or dict(os.environ) != _ENVIRONMENT:
        raise InvokerBlocked('DEDICATED_INTERPRETER_FLAGS_PLATFORM_ENVIRONMENT')
    recheck = state.get('recheck', False)
    stack = state['stack']
    directories = {}
    placements = (_SOURCE_ROOT, _DISTRIBUTION_ROOT, _AUTHORITY_ROOT, _EVIDENCE_ROOT)
    if tuple(hashlib.sha256(path.encode()).hexdigest() for path in placements) != (
            '4424b196a75c209a700e2f458c69930ebb4f391a69a534d0fa411e66f07a37aa',
            '643fa39c2b8f4df418c8b7337c14ad058de8ef109a7f28b2bd686a96f3e87aa9',
            '144385334db3a9fe2b6903a931f708d59b38bf57ce6b0bdda3fc068e6131d611',
            'e82c8b472238bca3ab739ef4f7264854e3581ffb400ccdfefc64dd392338d96b',
    ):
        raise InvokerBlocked('REVIEWED_CI02_PLACEMENT_REQUIRED')
    for key, path in (('source', _SOURCE_ROOT), ('distribution', _DISTRIBUTION_ROOT), ('authority', _AUTHORITY_ROOT), ('evidence', _EVIDENCE_ROOT)):
        directory = state.get(key + '_dir')
        if directory is None:
            directory = stack.enter_context(p.files.Directory(path))
            state[key + '_dir'] = directory
        directory.check()
        for index in range(1, len(path.split('/'))):
            ancestor = '/'.join(path.split('/')[:index]) or '/'
            with p.files.Directory(ancestor) as parent:
                metadata = os.fstat(parent.fd)
                if metadata.st_uid not in (0, os.getuid()) or metadata.st_mode & 0o022:
                    raise InvokerBlocked('INPUT_ANCESTOR_OWNER_MODE:' + key)
        held = os.fstat(directory.fd)
        if held.st_uid != os.getuid() or held.st_mode & 0o022:
            raise InvokerBlocked('INPUT_ROOT_OWNER_MODE:' + key)
        directories[key] = directory
    entries = set(os.listdir(directories['evidence'].fd))
    expected_entries = set(_INPUT_NAMES)
    if recheck:
        expected_entries.add('OUTER_INTENT.json')
    if entries != expected_entries:
        raise InvokerBlocked('EVIDENCE_EXACT_INPUT_AND_OUTPUT_SLOTS')
    if set(os.listdir(directories['authority'].fd)) != {'EXECUTION_REVIEW.json', 'EXECUTION_GRANT.json'}:
        raise InvokerBlocked('AUTHORITY_EXACT_INPUT_SLOTS')

    def read(directory, name, cap, digest=None, length=None):
        parts = name.split('/')
        for index in range(1, len(parts)):
            with p.files.Directory(str(directory.path) + '/' + '/'.join(parts[:index])) as parent:
                metadata = os.fstat(parent.fd)
                if metadata.st_uid not in (0, os.getuid()) or metadata.st_mode & 0o022:
                    raise InvokerBlocked('INPUT_PARENT_OWNER_MODE:' + name)
        with directory.opened(name) as fd:
            before = os.fstat(fd)
            p.files.regular(before)
            if before.st_uid not in (0, os.getuid()) or before.st_mode & 0o022 or before.st_size > cap or (length is not None and before.st_size != length):
                raise InvokerBlocked('INPUT_TYPE_SIZE_OWNER_MODE:' + name)
            chunks, total = [], 0
            while total <= cap:
                chunk = os.read(fd, min(65536, cap + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            wire = b''.join(chunks)
            if len(wire) > cap or p.files.stamp(before) != p.files.stamp(os.fstat(fd)) or (digest is not None and p.sb.sha256(wire) != digest) or (length is not None and len(wire) != length):
                raise InvokerBlocked('INPUT_PIN_OR_STAMP:' + name)
            return wire

    retained = {}
    for name, pin, cap, key in (
            ('IMPLEMENTATION_BINDING.json', pins.implementation_binding_sha256, 1048576, 'binding'),
            ('HUMAN_EXECUTION_DECISION.txt', pins.human_execution_decision_sha256, 65536, 'human'),
            ('EXECUTION_REVIEW.json', pins.review_wire_sha256, 1048576, 'review'),
            ('EXECUTION_GRANT.json', pins.grant_wire_sha256, 1048576, 'grant')):
        retained[key] = read(directories['authority' if key in ('review', 'grant') else 'evidence'], name, cap, pin)
    # Review/grant semantics belong exclusively to the unchanged validator below.
    binding = p.sb.strict_json(retained['binding'])
    source_wire = read(directories['source'], 'xcsoa_runtime/supervision/ci02_trusted_invoker.py', 1048576)
    source_identity = {'path': _SOURCE_ROOT + '/xcsoa_runtime/supervision/ci02_trusted_invoker.py', 'bytes': len(source_wire), 'sha256': p.sb.sha256(source_wire)}
    helper_rows = [{'module_key': k, 'path': _SOURCE_ROOT + '/' + r, 'bytes': n, 'sha256': h} for k, r, n, h in _HELPERS]
    for _, relative, length, digest in _HELPERS:
        read(directories['source'], relative, 1048576, digest, length)
    for relative, length, digest in _CANONICAL_SOURCES:
        read(directories['source'], relative, 4194304, digest, length)
    expected_scope = {'files_to_add': ['xcsoa_runtime/supervision/ci02_trusted_invoker.py', 'tests/test_ci02_trusted_invoker.py'], 'files_to_modify': []}
    if binding.get('schema') != 'CI02_R2_OUTER_IMPLEMENTATION_BINDING_V1' or binding.get('candidate_source') != source_identity or binding.get('helpers') != helper_rows or binding.get('approved_scope') != expected_scope or binding.get('distribution_identity') != _DISTRIBUTION_IDENTITY or binding.get('prior_distribution_review_sha256') != _PRIOR_REVIEW or binding.get('outer_runtime') != _OUTER_RUNTIME:
        raise InvokerBlocked('CURRENT_REVIEWED_IMPLEMENTATION_BINDING')
    repo = binding.get('current_repo', {})
    if repo.get('root') != _SOURCE_ROOT or any(type(repo.get(k)) is not str or not repo[k] for k in ('head', 'tree', 'branch', 'index_sha256', 'porcelain_v2_sha256')):
        raise InvokerBlocked('EXTERNAL_CURRENT_REPO_PREFLIGHT_REQUIRED')
    for k in ('index_sha256', 'porcelain_v2_sha256'):
        p.sb.require_digest(repo[k])
    # Runtime rows are a literal finite candidate set, separate from W's profile.
    actual_files, actual_builtins, actual_frozen = {}, [], []
    excluded = {k for k, _, _, _ in _HELPERS} | {'_ci02_outer_m01', '__main__'}
    for name, module in tuple(sys.modules.items()):
        if name in excluded or module is None or getattr(module, '__file__', None) == source_identity['path']:
            continue
        spec = getattr(module, '__spec__', None)
        origin = getattr(spec, 'origin', None)
        if origin == 'built-in':
            actual_builtins.append(name)
        elif origin == 'frozen':
            actual_frozen.append(name)
        elif getattr(module, '__file__', None):
            actual_files[name] = module.__file__
        else:
            raise InvokerBlocked('UNEXPECTED_OUTER_MODULE:' + name)
    expected_files = {r['module']: r['path'] for r in _OUTER_RUNTIME['files']}
    if actual_files != expected_files or sorted(actual_builtins) != _OUTER_RUNTIME['builtins'] or sorted(actual_frozen) != _OUTER_RUNTIME['frozen']:
        raise InvokerBlocked('FINITE_OUTER_MODULE_CLOSURE')
    for row in _OUTER_RUNTIME['files'] + _OUTER_RUNTIME['images']:
        wire = p.sb.open_verified_source(row['path'], row['sha256'], row['bytes'])
        if len(wire) != row['bytes']:
            raise InvokerBlocked('OUTER_RUNTIME_LENGTH')
    if _OUTER_RUNTIME['images'][0]['path'] != _PYTHON or _OUTER_RUNTIME['images'][0]['sha256'] != _PYTHON_SHA256 or _OUTER_RUNTIME['images'][1]['path'] != _FRAMEWORK or _OUTER_RUNTIME['images'][1]['sha256'] != _FRAMEWORK_SHA256:
        raise InvokerBlocked('INTERPRETER_FRAMEWORK_PINS')
    # No unlisted directory, symlink or special file is a distribution member.
    seen = set()
    def enumerate_directory(directory, prefix=''):
        for name in os.listdir(directory.fd):
            relative = prefix + name
            info = directory.stat(name)
            if stat.S_ISDIR(info.st_mode):
                if relative not in ('candidate', 'candidate/policies', 'runtime_inputs'):
                    raise InvokerBlocked('EXTRA_DISTRIBUTION_DIRECTORY')
                with p.files.Directory(str(directory.path) + '/' + name) as child:
                    if os.fstat(child.fd).st_uid != os.getuid() or os.fstat(child.fd).st_mode & 0o022:
                        raise InvokerBlocked('DISTRIBUTION_PARENT_OWNER_MODE')
                    enumerate_directory(child, relative + '/')
            elif stat.S_ISREG(info.st_mode):
                seen.add(relative)
            else:
                raise InvokerBlocked('DISTRIBUTION_NONREGULAR')
    enumerate_directory(directories['distribution'])
    if seen != {r for r, _, _ in _DISTRIBUTION}:
        raise InvokerBlocked('EXACT_25_DISTRIBUTION_MEMBERS')
    distribution = {}
    for relative, length, digest in _DISTRIBUTION:
        distribution[relative] = read(directories['distribution'], relative, 4194304, digest, length)
    records = [{'path': r, 'bytes': n, 'sha256': h} for r, n, h in _DISTRIBUTION]
    if p.sb.sha256(p.sb.canonical(records)) != _DISTRIBUTION_IDENTITY:
        raise InvokerBlocked('DISTRIBUTION_AGGREGATE')
    envelope = p.sb.strict_json(distribution['CI02_EXECUTION_ENVELOPE_R2.json'])
    argv = p.sb.strict_json(distribution['runtime_inputs/W_ARGV.json'])
    if envelope['campaign_id'] != _CAMPAIGN or envelope['contract_sha256'] != _CONTRACT or envelope['human_decision_sha256'] != _H_TRUST or envelope['roles']['W']['launch_argv'] != argv or argv[:5] != [_PYTHON, '-I', '-S', '-B', '-c'] or len(argv) != 6 or argv[5].encode('utf-8') != distribution['runtime_inputs/W_BOOTSTRAP.py.txt']:
        raise InvokerBlocked('EXACT_ENVELOPE_ARGV_BOOTSTRAP')
    profile = p.sb.strict_json(distribution['runtime_inputs/RUNTIME_PROFILE.json'])
    if profile['interpreter'] != {'path': _PYTHON, 'sha256': _PYTHON_SHA256} or profile['framework']['sha256'] != _FRAMEWORK_SHA256 or profile['environment'] != _ENVIRONMENT or profile['cwd'] != _CWD:
        raise InvokerBlocked('FROZEN_PROFILE')
    for role in ('W', 'C', 'S'):
        own = envelope['roles'][role]
        if p.sb.sha256(distribution['candidate/policies/' + role + '.sb']) != own['policy_sha256'] or own['runtime_profile_sha256'] != p.sb.sha256(distribution['runtime_inputs/RUNTIME_PROFILE.json']):
            raise InvokerBlocked('EXACT_ROLE_POLICY_PROFILE')
    if recheck:
        if retained != state['retained'] or distribution != state['distribution']:
            raise InvokerBlocked('MUTABLE_INPUT_CHANGED')
        read(directories['evidence'], 'OUTER_INTENT.json', _EVIDENCE_CAP, state['intent_sha256'])
    else:
        state.update(retained=retained, binding=binding, source_identity=source_identity,
                     distribution=distribution, envelope=envelope, argv=tuple(argv), pins=dataclasses.asdict(pins), evidence_validated=True)


def _retain_w_bundle(p, state, stack):
    fd = stack.enter_context(state['distribution_dir'].opened('runtime_inputs/W_BUNDLE.json'))
    before = os.fstat(fd)
    p.files.regular(before)
    row = next(r for r in _DISTRIBUTION if r[0] == 'runtime_inputs/W_BUNDLE.json')
    if fd < 5 or before.st_size != row[1]:
        raise InvokerBlocked('RETAINED_W_SOURCE_FD_SIZE')
    chunks, total = [], 0
    while total <= row[1]:
        chunk = os.read(fd, min(65536, row[1] + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    wire = b''.join(chunks)
    if len(wire) != row[1] or p.files.stamp(before) != p.files.stamp(os.fstat(fd)):
        raise InvokerBlocked('RETAINED_W_SOURCE_CHANGED')
    obj, modules, data = p.sb.decode_bundle(wire, row[2], 'W')
    context = obj['context']
    if wire != state['distribution'][row[0]] or data['policy'] != state['distribution']['candidate/policies/W.sb'] or data['runtime_profile'] != state['distribution']['runtime_inputs/RUNTIME_PROFILE.json']:
        raise InvokerBlocked('RETAINED_W_DATA_CONTEXT')
    for key, value in state['envelope']['authority_static'].items():
        if context.get(key) != value:
            raise InvokerBlocked('RETAINED_W_CONTEXT:' + key)
    if context['role'] != 'W' or context['bundle_fd'] != 3 or context['receipt_fd'] != 4 or context['python'] != _PYTHON or context['envelope_path'] != _DISTRIBUTION_ROOT + '/CI02_EXECUTION_ENVELOPE_R2.json' or context['review_path'] != _AUTHORITY_ROOT + '/EXECUTION_REVIEW.json' or context['grant_path'] != _AUTHORITY_ROOT + '/EXECUTION_GRANT.json':
        raise InvokerBlocked('RETAINED_W_FIXED_DESCRIPTION')
    for key, digest in state['envelope']['roles']['W']['module_sha256'].items():
        if p.sb.sha256(modules[key]) != digest:
            raise InvokerBlocked('RETAINED_W_MODULE')
    os.lseek(fd, 0, os.SEEK_SET)
    state.update(w_fd=fd, w_stamp=p.files.stamp(before), w_context=context,
                 w_source={'type': 'REGULAR', 'bytes': row[1], 'sha256': row[2], 'offset': 0})


def _reserve_cwd(p, state, stack):
    parent = stack.enter_context(p.files.Directory('/private/tmp'))
    parent.check()
    info = os.fstat(parent.fd)
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o1777:
        raise InvokerBlocked('FIXED_TMP_PARENT_OWNER_MODE')
    # mkdir_new is exclusive, including incumbent or dangling-symlink leaves.
    state['reservation'] = 'CREATION_ENTERED_UNKNOWN'
    cwd = stack.enter_context(parent.mkdir_new(_CWD_LEAF))
    state['reservation'] = 'CREATED_NO_REUSE'
    cwd.check()
    held = os.fstat(cwd.fd)
    if held.st_uid != os.getuid() or stat.S_IMODE(held.st_mode) != 0o700:
        raise InvokerBlocked('CWD_OWNER_MODE')
    if cwd.sync() != 'FSYNC_EXECUTED' or parent.sync() != 'FSYNC_EXECUTED':
        raise InvokerBlocked('CWD_SYNC_REQUIRED')
    state['cwd_identity'] = {'dev': held.st_dev, 'ino': held.st_ino, 'uid': held.st_uid, 'mode': 0o700, 'sync': 'FSYNC_EXECUTED'}
    state['cwd_dir'] = cwd
    os.chdir(_CWD)
    cwd.check()
    named = os.stat('.', follow_symlinks=False)
    if (named.st_dev, named.st_ino) != (held.st_dev, held.st_ino) or os.getcwd() != _CWD or dict(os.environ) != _ENVIRONMENT:
        raise InvokerBlocked('ACTUAL_RESERVED_CWD_ENVIRONMENT')


def _validate_future_w_authority(p, pins, state):
    anchor = {'schema': 'CI02_R2_TRUSTED_INVOCATION_V1',
              'envelope_sha256': p.sb.sha256(state['distribution']['CI02_EXECUTION_ENVELOPE_R2.json']),
              'review_sha256': pins.review_wire_sha256, 'grant_sha256': pins.grant_wire_sha256}
    wire = p.sb.canonical(anchor) + b'\n'
    if not 0 < len(wire) <= 1024:
        raise InvokerBlocked('PREPARED_WIRE_SIZE')
    state.update(prepared_wire=wire, prepared_wire_sha256=p.sb.sha256(wire), receipt_phase='PREPARED_WIRE')
    context = dict(state['w_context'], bundle_sha256=state['w_source']['sha256'],
                   bootstrap_sha256=state['envelope']['roles']['W']['bootstrap_sha256'],
                   launch_argv=list(state['argv']),
                   bootstrap_receipt=dict(anchor, receipt_sha256=state['prepared_wire_sha256']))
    # The unchanged full validator is the only P4 semantic implementation.
    envelope, authority, invocation = p.launcher.validate_authority(context)
    if envelope != state['envelope']:
        raise InvokerBlocked('AUTHORITY_REOPEN_ENVELOPE_CHANGED')
    state['outer_authority_validation'] = {'phase': 'PREPARED_WIRE', 'receipt_sha256': invocation['receipt_sha256']}


def _prepare_w_descriptors(p, state):
    if not state['fd_slots_reserved'] or set(state['owned_fds']) != {3, 4}:
        raise InvokerBlocked('OWNED_FD_RESERVATIONS_REQUIRED')
    fd, wire = state['w_fd'], state['prepared_wire']
    if fd < 5 or not stat.S_ISREG(os.fstat(fd).st_mode) or p.files.stamp(os.fstat(fd)) != state['w_stamp']:
        raise InvokerBlocked('SAME_RETAINED_W_SOURCE_REQUIRED')
    if type(wire) is not bytes or not 0 < len(wire) <= 1024 or not wire.endswith(b'\n'):
        raise InvokerBlocked('FD4_WIRE_SIZE_LF')
    obj = p.sb.strict_json(wire[:-1])
    if set(obj) != {'schema', 'envelope_sha256', 'review_sha256', 'grant_sha256'} or obj['schema'] != 'CI02_R2_TRUSTED_INVOCATION_V1' or p.sb.sha256(wire) != state['prepared_wire_sha256']:
        raise InvokerBlocked('FD4_WIRE_SCHEMA_HASH')
    for key in ('envelope_sha256', 'review_sha256', 'grant_sha256'):
        p.sb.require_digest(obj[key])
    os.lseek(fd, 0, os.SEEK_SET)
    os.dup2(fd, 3, inheritable=False)
    os.dup2(3, 4, inheritable=False)
    if os.get_inheritable(3) or os.get_inheritable(4) or p.files.stamp(os.fstat(3)) != state['w_stamp'] or p.files.stamp(os.fstat(4)) != state['w_stamp']:
        raise InvokerBlocked('REGULAR_NONINHERITABLE_FD4_RESERVATION')
    p.control.prepare_receipt_fd(wire, target=4)
    if not stat.S_ISFIFO(os.fstat(4).st_mode) or os.get_inheritable(4) or os.get_blocking(4) or os.lseek(3, 0, os.SEEK_CUR) != 0:
        raise InvokerBlocked('FD_HANDOFF_READINESS')
    pipe_stat = os.fstat(4)
    state['fd4_identity'] = (pipe_stat.st_dev, pipe_stat.st_ino)
    state['receipt_phase'] = 'PIPE_READY'
    state['fd4'] = {'type': 'FIFO', 'bytes': len(wire), 'sha256': state['prepared_wire_sha256'],
                    'writer_closed_by_helper': True, 'consumption_observed': False,
                    'postbootstrap_planned_type': 'REGULAR_FD3_DUPLICATE'}


def _write_outer_receipt(p, state, name, record):
    if name not in _OUTPUT_NAMES:
        raise InvokerBlocked('FIXED_OUTPUT_SLOT_REQUIRED')
    value = dict(record, role='OBSERVATION_NOT_AUTHORITY', task_id=_CWD_LEAF, campaign_id=_CAMPAIGN,
                 distribution_id='CI02B-R2-DISTRIBUTION-20261004T124109Z', retry_allowed=False,
                 inner_campaign_launches='UNKNOWN', inner_authorization_consumed='UNKNOWN',
                 inner_output_references=[{'path': _CWD + '/control/' + name, 'sha256': 'UNKNOWN',
                                           'collection': 'SEPARATE_AUTHORIZED_EXECUTOR_PACKAGING'}
                                          for name in ('ADMISSION.json', 'PROCESS_CLEANUP.json')],
                 causal_verdict='UNKNOWN', A4='BLOCKED / NOT_ACCEPTED / NOT_CLOSED')
    if 'outcome_persisted' in value or 'self_sha256' in value:
        raise InvokerBlocked('SELF_PERSISTENCE_OR_HASH_CLAIM_FORBIDDEN')
    wire = p.sb.canonical(value) + b'\n'
    if len(wire) > _EVIDENCE_CAP:
        raise InvokerBlocked('OUTER_RECEIPT_SIZE')
    directory = state['evidence_dir']
    directory.check()
    if directory.stat(name) is not None:
        raise InvokerBlocked('OUTPUT_SLOT_OCCUPIED')
    directory.write_new(name, wire)
    if directory.sync() != 'FSYNC_EXECUTED':
        raise InvokerBlocked('OUTER_RECEIPT_DIRECTORY_SYNC_REQUIRED')
    if name == 'OUTER_INTENT.json':
        state['intent_sha256'] = p.sb.sha256(wire)


def _launch_w_once(state):
    if state.get('attempt_entered', 0):
        raise InvokerBlocked('W_ATTEMPT_ALREADY_ENTERED')
    if not state.get('launch_ready'):
        raise InvokerBlocked('ALL_PREW_CHECKS_AND_INTENT_REQUIRED')
    start = time.monotonic_ns()
    state.update(attempt_entered=1, outer_start_ns=start, deadline_ns=start + _OBSERVATION_NS,
                 w_birth='UNKNOWN', w_reap='W_REAP_UNCONFIRMED', orphan_status='ORPHAN_STATUS_UNKNOWN')
    try:
        handle = _OwnedWProcess(list(state['argv']), cwd=_CWD, env=dict(_ENVIRONMENT),
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, close_fds=True, pass_fds=(3, 4), shell=False)
    except BaseException:
        state['terminal_state'] = 'START_AMBIGUOUS'
        raise
    state.update(w_birth='DIRECT_CONSTRUCTOR_RETURN', w_pid=handle.pid)
    return handle


def _observe_w(handle, state):
    result = {'w_reap': 'W_REAP_UNCONFIRMED', 'orphan_status': 'ORPHAN_STATUS_UNKNOWN',
              'wait_calls': 0, 'raw_wait': None, 'reason': 'OBSERVATION_EXPIRED'}
    if type(handle.pid) is not int or handle.pid <= 0:
        result['reason'] = 'INVALID_DIRECT_W_PID'
        state.update(result)
        return result
    previous = state['outer_start_ns']
    for _ in range(_WAIT_CAP):
        start = time.monotonic_ns()
        if start < previous:
            result['reason'] = 'CLOCK_REGRESSION'
            break
        if start >= state['deadline_ns']:
            break
        result['wait_calls'] += 1
        try:
            pid, raw = os.waitpid(handle.pid, os.WNOHANG)
        except OSError as exc:
            result.update(reason='RAW_WAIT_ERROR', wait_errno=exc.errno, wait_start_ns=start,
                          wait_finish_ns=time.monotonic_ns())
            break
        finish = time.monotonic_ns()
        if pid == handle.pid and pid > 0 and (os.WIFEXITED(raw) or os.WIFSIGNALED(raw)):
            handle.returncode = os.waitstatus_to_exitcode(raw)
            result.update(w_reap='W_REAP_CONFIRMED', orphan_status='DIRECT_W_REAP_CONFIRMED',
                          raw_wait={'pid': pid, 'status': raw, 'start_ns': start, 'finish_ns': finish},
                          reason='TERMINAL_RAW_WAIT', returncode=handle.returncode,
                          deadline_overrun=finish >= state['deadline_ns'], clock_regression=finish < start)
            break
        if pid != 0 or raw != 0:
            result.update(reason='INVALID_RAW_WAIT_RESULT', raw_wait={'pid': pid, 'status': raw, 'start_ns': start, 'finish_ns': finish})
            break
        if finish < start:
            result['reason'] = 'CLOCK_REGRESSION'
            break
        if finish >= state['deadline_ns']:
            break
        time.sleep(min(_SLEEP_NS, state['deadline_ns'] - finish) / 1_000_000_000)
        after_sleep = time.monotonic_ns()
        if after_sleep < finish:
            result['reason'] = 'CLOCK_REGRESSION'
            break
        if after_sleep == start:
            result['reason'] = 'CLOCK_STAGNANT'
            break
        if after_sleep >= state['deadline_ns']:
            break
        previous = after_sleep
    else:
        result['reason'] = 'WAIT_CALL_CAP'
    state.update(result)
    return result


def main(argv=None):
    """Dedicated fixed operator entry. No production injection or retry seam."""
    state = {'owned_fds': [], 'attempt_entered': 0, 'reservation': 'NOT_CREATED',
             'w_birth': 'NOT_ATTEMPTED', 'w_reap': 'W_REAP_UNCONFIRMED',
             'evidence_incomplete': False}
    p = None
    exit_code = 2
    stage = 'INITIAL_PIN_AND_FD_RESERVATION'
    try:
        with contextlib.ExitStack() as stack:
            state['stack'] = stack
            try:
                pins = _parse_pins(sys.argv[1:] if argv is None else argv)
                if sys.platform != 'darwin' or (os.uname().sysname, os.uname().release, os.uname().machine) != _PLATFORM or sys.executable != _PYTHON or sys.version_info[:2] != (3, 9) or sys.flags.optimize != 0 or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and sys.flags.ignore_environment and sys.flags.no_user_site) or threading.active_count() != 1 or dict(os.environ) != _ENVIRONMENT:
                    raise InvokerBlocked('DEDICATED_INITIAL_INVOCATION_REQUIRED')
                _reserve_fd_slots(state)
                stage = 'EXACT_HELPER_LOADING'
                p = _load_primitives()
                stage = 'RAW_INPUT_PREFLIGHT'
                _preflight_bound_inputs(p, pins, state)
                stage = 'RETAIN_W_SOURCE'
                _retain_w_bundle(p, state, stack)
                stage = 'CWD_RESERVATION'
                _reserve_cwd(p, state, stack)
                stage = 'FUTURE_W_AUTHORITY_VALIDATION'
                _validate_future_w_authority(p, pins, state)
                stage = 'FD_HANDOFF_PREPARATION'
                _prepare_w_descriptors(p, state)
                stage = 'DURABLE_OUTER_INTENT'
                _write_outer_receipt(p, state, 'OUTER_INTENT.json', {
                    'creation_state': 'RESERVED_NOT_STARTED', 'pins': state['pins'],
                    'candidate_source': state['source_identity'], 'implementation_binding_sha256': pins.implementation_binding_sha256,
                    'helpers': state['binding']['helpers'], 'outer_runtime': _OUTER_RUNTIME,
                    'distribution_identity': _DISTRIBUTION_IDENTITY, 'prior_distribution_review_sha256': _PRIOR_REVIEW,
                    'source_provenance_sha256': p.sb.sha256(state['distribution']['DISTRIBUTION_PROVENANCE.json']),
                    'environment_sha256': p.sb.sha256(p.sb.canonical(_ENVIRONMENT)),
                    'argv_sha256': p.sb.sha256(p.sb.canonical(list(state['argv']))),
                    'cwd_identity': state['cwd_identity'], 'fd3': state['w_source'], 'fd4': state['fd4'],
                    'outer_authority_validation': state['outer_authority_validation'],
                    'observation_ns': _OBSERVATION_NS, 'wait_cap': _WAIT_CAP, 'hard_constructor_timeout_claimed': False})
                stage = 'MUTABLE_PRECONDITION_RECHECK'
                state['recheck'] = True
                _preflight_bound_inputs(p, pins, state)
                state['cwd_dir'].check()
                cwd_stat = os.fstat(state['cwd_dir'].fd)
                pipe_stat = os.fstat(4)
                if cwd_stat.st_uid != os.getuid() or stat.S_IMODE(cwd_stat.st_mode) != 0o700 or (pipe_stat.st_dev, pipe_stat.st_ino) != state['fd4_identity'] or os.get_blocking(4):
                    raise InvokerBlocked('FINAL_CWD_OWNER_MODE_PIPE_IDENTITY')
                if os.getcwd() != _CWD or p.files.stamp(os.fstat(state['w_fd'])) != state['w_stamp'] or os.lseek(3, 0, os.SEEK_CUR) != 0 or p.files.stamp(os.fstat(3)) != state['w_stamp'] or not stat.S_ISFIFO(os.fstat(4).st_mode) or os.get_inheritable(3) or os.get_inheritable(4):
                    raise InvokerBlocked('FINAL_CWD_SOURCE_FD_READINESS')
                state['launch_ready'] = True
                stage = 'SOLE_W_CREATION_ATTEMPT'
                handle = _launch_w_once(state)
                stage = 'DIRECT_W_OBSERVATION'
                _observe_w(handle, state)
                # Operator exit zero confirms direct-W reap only, never causal success.
                exit_code = 0 if state['w_reap'] == 'W_REAP_CONFIRMED' else 2
            except BaseException as exc:
                state.update(failure_stage=stage, error=type(exc).__name__, error_detail=str(exc)[:256])
            finally:
                # Only owned copies; after birth no source read or seek is performed.
                for fd in tuple(state['owned_fds']):
                    try:
                        os.close(fd)
                    except OSError as exc:
                        state.update(evidence_incomplete=True, cleanup_error=type(exc).__name__)
                        exit_code = 2
                state['owned_fds'].clear()
                if p is not None and state.get('evidence_validated'):
                    try:
                        _write_outer_receipt(p, state, 'OUTER_RESULT.json', {
                            k: v for k, v in state.items() if k in (
                                'attempt_entered', 'reservation', 'w_birth', 'w_pid', 'w_reap', 'orphan_status',
                                'outer_start_ns', 'deadline_ns', 'raw_wait', 'wait_calls', 'wait_errno',
                                'wait_start_ns', 'wait_finish_ns', 'returncode', 'deadline_overrun', 'clock_regression',
                                'reason', 'terminal_state', 'failure_stage', 'error', 'error_detail',
                                'cleanup_error', 'evidence_incomplete', 'receipt_phase', 'intent_sha256')})
                    except BaseException as exc:
                        state.update(evidence_incomplete=True, outcome_error=type(exc).__name__)
                        exit_code = 2
                if state.get('failure_stage') or state['evidence_incomplete']:
                    # Bounded parent/Executor output; not a claim to durable persistence.
                    print(json.dumps({k: state[k] for k in ('attempt_entered', 'w_birth', 'w_reap', 'evidence_incomplete', 'failure_stage', 'error', 'outcome_error') if k in state}, sort_keys=True), file=sys.stderr)
    except BaseException as exc:
        # Context-close failure cannot erase an already recorded direct wait.
        print(json.dumps({'attempt_entered': state['attempt_entered'],
                          'w_birth': state['w_birth'], 'w_reap': state['w_reap'],
                          'evidence_incomplete': True, 'context_cleanup_error': type(exc).__name__},
                         sort_keys=True), file=sys.stderr)
        exit_code = 2
    return exit_code


if __name__ == '__main__':
    raise SystemExit(main())
