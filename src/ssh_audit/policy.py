"""
   The MIT License (MIT)

   Copyright (C) 2020-2025 Joe Testa (jtesta@positronsecurity.com)

   Permission is hereby granted, free of charge, to any person obtaining a copy
   of this software and associated documentation files (the "Software"), to deal
   in the Software without restriction, including without limitation the rights
   to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
   copies of the Software, and to permit persons to whom the Software is
   furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be included in
   all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
   OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
   THE SOFTWARE.
"""
import base64
import copy
import heapq
import json
import re
import sys

from typing import Dict, List, Set, Tuple
from typing import Optional, Any, Union, cast
from datetime import date

from ssh_audit import exitcodes
from ssh_audit.banner import Banner
from ssh_audit.builtin_policies import BUILTIN_POLICIES
from ssh_audit.globals import SNAP_PACKAGE, SNAP_PERMISSIONS_ERROR
from ssh_audit.ssh2_kex import SSH2_Kex


# Validates policy files and performs policy testing
class Policy:  # pylint: disable=too-many-instance-attributes

    # The two directions tracked by cipher order policies, and their corresponding policy-file keys.
    CIPHER_ORDER_DIRECTIONS: Tuple[str, ...] = ('client_to_server', 'server_to_client')
    CIPHER_ORDER_KEYS: Tuple[str, ...] = ('cipher_order.client_to_server', 'cipher_order.server_to_client')

    # Prefixes for the directives used in composed policy files.  "compose" declares the composition (its value is
    # the composition name); "layer.<id>" maps a layer id to the content index of a plain policy; and
    # "layer_content.<n>" holds the base64-encoded text of the n-th distinct plain policy.  Deduplicating layer
    # content by index keeps the output small when many layer ids refer to identical policies.
    COMPOSE_FLAG_KEY = 'compose'
    COMPOSE_LAYER_PREFIX = 'layer.'
    COMPOSE_CONTENT_PREFIX = 'layer_content.'

    # A layer id is a non-empty run of ASCII letters, digits, or hyphens.
    _LAYER_ID_RE = re.compile(r'[A-Za-z0-9-]+')


    WARNING_DEPRECATED_DIRECTIVES = "\nWARNING: this policy is using deprecated features.  Future versions of ssh-audit may remove support for them.  Re-generating the policy file is perhaps the most straight-forward way of resolving this issue.  Manually converting the 'hostkey_size_*', 'cakey_size_*', and 'dh_modulus_size_*' directives into the new format is another option.\n"

    def __init__(self, policy_file: Optional[str] = None, policy_data: Optional[str] = None, manual_load: bool = False, json_output: bool = False) -> None:
        self._name: Optional[str] = None
        self._version: Optional[str] = None
        self._banner: Optional[str] = None
        self._compressions: Optional[List[str]] = None
        self._host_keys: Optional[List[str]] = None
        self._optional_host_keys: Optional[List[str]] = None
        self._kex: Optional[List[str]] = None
        self._ciphers: Optional[List[str]] = None
        self._macs: Optional[List[str]] = None
        # Holds the approved cipher ordering per direction when a cipher order policy is enabled; None means the feature is not in use.
        self._cipher_order: Optional[Dict[str, List[str]]] = None
        self._hostkey_sizes: Optional[Dict[str, Dict[str, Union[int, str, bytes]]]] = None
        self._dh_modulus_sizes: Optional[Dict[str, int]] = None
        self._server_policy = True
        self._allow_algorithm_subset_and_reordering = False
        self._allow_hostkey_subset_and_reordering = False
        self._allow_larger_keys = False
        self._errors: List[Any] = []
        self._updated_builtin_policy_available = False  # If True, an outdated built-in policy was loaded.

        # When this policy is a composition, this holds the (layer id, plain Policy) pairs sorted by layer id.
        # Each layer's plain policy text is embedded in the composition itself, so evaluation is unaffected by
        # later changes to (or deletion of) the files the layers were originally read from.
        self._composed_layers: List[Tuple[str, 'Policy']] = []
        self._is_composed = False

        # Raw composition directives, collected while parsing and resolved after all lines are read.
        self._compose_flag: Optional[str] = None
        self._compose_layer_refs: Dict[str, int] = {}  # Layer id -> index into _compose_contents.
        self._compose_contents: Dict[int, str] = {}  # Content index -> base64-encoded plain policy text.
        self._plain_field_seen = False  # True if any non-composition directive appeared.

        self._name_and_version: str = ''

        # If invoked while JSON output is expected, send warnings to stderr instead of stdout (which would corrupt the JSON output).
        self._json_output = json_output
        if json_output:
            self._warning_target = sys.stderr
        else:
            self._warning_target = sys.stdout

        # Ensure that only one mode was specified.
        num_modes = 0
        if policy_file is not None:
            num_modes += 1
        if policy_data is not None:
            num_modes += 1
        if manual_load is True:
            num_modes += 1

        if num_modes != 1:
            raise RuntimeError('Exactly one of the following can be specified only: policy_file, policy_data, or manual_load')

        if manual_load:
            return

        if policy_file is not None:
            try:
                with open(policy_file, "r", encoding='utf-8') as f:
                    policy_data = f.read()
            except FileNotFoundError:
                print("Error: policy file not found: %s" % policy_file)
                sys.exit(exitcodes.UNKNOWN_ERROR)
            except PermissionError as e:
                # If installed as a Snap package, print a more useful message with potential work-arounds.
                if SNAP_PACKAGE:
                    print(SNAP_PERMISSIONS_ERROR)
                else:
                    print("Error: insufficient permissions: %s" % str(e))
                sys.exit(exitcodes.UNKNOWN_ERROR)

        lines = []
        if policy_data is not None:
            lines = policy_data.split("\n")

        for line in lines:
            line = line.strip()
            if (len(line) == 0) or line.startswith('#'):
                continue

            key = None
            val = None
            try:
                # Embedded layer content is base64 with padding stripped, so it never contains '='; the strict
                # two-way split used for plain policies therefore remains valid for compositions too.
                key, val = line.split('=')
            except ValueError as ve:
                raise ValueError("could not parse line: %s" % line) from ve

            key = key.strip()
            val = val.strip()

            is_compose_key = False
            if key == Policy.COMPOSE_FLAG_KEY:
                is_compose_key = True
            elif key.startswith(Policy.COMPOSE_LAYER_PREFIX):
                is_compose_key = True
            elif key.startswith(Policy.COMPOSE_CONTENT_PREFIX):
                is_compose_key = True
            if not is_compose_key:
                self._plain_field_seen = True

            if key not in ['name', 'version', 'banner', 'compressions', 'host keys', 'optional host keys', 'key exchanges', 'ciphers', 'macs', 'client policy', 'host_key_sizes', 'dh_modulus_sizes', 'allow_algorithm_subset_and_reordering', 'allow_hostkey_subset_and_reordering', 'allow_larger_keys', Policy.CIPHER_ORDER_KEYS[0], Policy.CIPHER_ORDER_KEYS[1]] and not key.startswith('hostkey_size_') and not key.startswith('cakey_size_') and not key.startswith('dh_modulus_size_') and not is_compose_key:
                raise ValueError("invalid field found in policy: %s" % line)

            if key in ['name', 'banner']:

                # If the banner value is blank, set it to "" so that the code below handles it.
                if len(val) < 2:
                    val = "\"\""

                if (val[0] != '"') or (val[-1] != '"'):
                    raise ValueError('the value for the %s field must be enclosed in quotes: %s' % (key, val))

                # Remove the surrounding quotes, and unescape quotes & newlines.
                val = val[1:-1]. replace("\\\"", "\"").replace("\\n", "\n")

                if key == 'name':
                    self._name = val
                elif key == 'banner':
                    self._banner = val

            elif key.startswith(Policy.COMPOSE_LAYER_PREFIX) or key.startswith(Policy.COMPOSE_CONTENT_PREFIX) or key == Policy.COMPOSE_FLAG_KEY:
                Policy._parse_compose_field(self, key, val)

            elif key == 'version':
                self._version = val

            elif key in ['compressions', 'host keys', 'optional host keys', 'key exchanges', 'ciphers', 'macs', Policy.CIPHER_ORDER_KEYS[0], Policy.CIPHER_ORDER_KEYS[1]]:
                try:
                    algs = val.split(',')
                except ValueError:
                    # If the value has no commas, then set the algorithm list to just the value.
                    algs = [val]

                # Strip whitespace in each algorithm name.
                algs = [alg.strip() for alg in algs]

                if key == 'compressions':
                    self._compressions = algs
                elif key == 'host keys':
                    self._host_keys = algs
                elif key == 'optional host keys':
                    self._optional_host_keys = algs
                elif key == 'key exchanges':
                    self._kex = algs
                elif key == 'ciphers':
                    self._ciphers = algs
                elif key == 'macs':
                    self._macs = algs
                else:
                    if self._cipher_order is None:
                        self._cipher_order = {}
                    if key == Policy.CIPHER_ORDER_KEYS[0]:
                        self._cipher_order[Policy.CIPHER_ORDER_DIRECTIONS[0]] = algs
                    else:
                        self._cipher_order[Policy.CIPHER_ORDER_DIRECTIONS[1]] = algs

            elif key.startswith('hostkey_size_'):  # Old host key size format.
                print(Policy.WARNING_DEPRECATED_DIRECTIVES, file=self._warning_target)  # Warn the user that the policy file is using deprecated directives.

                hostkey_type = key[13:]
                hostkey_size = int(val)

                if self._hostkey_sizes is None:
                    self._hostkey_sizes = {}

                self._hostkey_sizes[hostkey_type] = {'hostkey_size': hostkey_size, 'ca_key_type': '', 'ca_key_size': 0}

            elif key.startswith('cakey_size_'):  # Old host key size format.
                print(Policy.WARNING_DEPRECATED_DIRECTIVES, file=self._warning_target)  # Warn the user that the policy file is using deprecated directives.

                hostkey_type = key[11:]
                ca_key_size = int(val)

                ca_key_type = 'ssh-ed25519'
                if hostkey_type in ['ssh-rsa-cert-v01@openssh.com', 'rsa-sha2-256-cert-v01@openssh.com', 'rsa-sha2-512-cert-v01@openssh.com']:
                    ca_key_type = 'ssh-rsa'

                if self._hostkey_sizes is None:
                    self._hostkey_sizes = {}
                self._hostkey_sizes[hostkey_type] = {'hostkey_size': hostkey_size, 'ca_key_type': ca_key_type, 'ca_key_size': ca_key_size}

            elif key == 'host_key_sizes':  # New host key size format.
                self._hostkey_sizes = json.loads(val)

                # Fill in the trimmed fields that were omitted from the policy.
                self._normalize_hostkey_sizes()

            elif key.startswith('dh_modulus_size_'):  # Old DH modulus format.
                print(Policy.WARNING_DEPRECATED_DIRECTIVES, file=self._warning_target)  # Warn the user that the policy file is using deprecated directives.

                dh_type = key[16:]
                dh_size = int(val)

                if self._dh_modulus_sizes is None:
                    self._dh_modulus_sizes = {}

                self._dh_modulus_sizes[dh_type] = dh_size

            elif key == 'dh_modulus_sizes':  # New DH modulus format.
                self._dh_modulus_sizes = json.loads(val)

            elif key.startswith('client policy') and val.lower() == 'true':
                self._server_policy = False
            elif key == 'allow_algorithm_subset_and_reordering' and val.lower() == 'true':
                self._allow_algorithm_subset_and_reordering = True
                self._allow_hostkey_subset_and_reordering = True  # We force subsets/reorderings of the host keys as well in this case.
            elif key == 'allow_hostkey_subset_and_reordering' and val.lower() == 'true':
                self._allow_hostkey_subset_and_reordering = True
            elif key == 'allow_larger_keys' and val.lower() == 'true':
                self._allow_larger_keys = True

        # A cipher order policy must define both directions, each as a non-empty list of unique, non-empty algorithm names.
        if self._cipher_order is not None:
            if set(self._cipher_order.keys()) != set(Policy.CIPHER_ORDER_DIRECTIONS):
                raise ValueError('a cipher order policy must define both cipher_order.client_to_server and cipher_order.server_to_client')
            for direction in Policy.CIPHER_ORDER_DIRECTIONS:
                self._cipher_order[direction] = Policy._validate_cipher_order_direction(direction, self._cipher_order[direction])

        # Resolve a composition, if one was described by the input.  This must happen before the name/version checks,
        # since a composition is not itself a plain policy and does not carry those fields in the usual way.
        if self._compose_flag is not None or len(self._compose_layer_refs) > 0 or len(self._compose_contents) > 0:
            Policy._finalize_composition(self)

        if self._is_composed:
            self._name_and_version = self._name if self._name is not None else ''
        else:
            if self._name is None:
                raise ValueError('The policy does not have a name field.')
            if self._version is None:
                raise ValueError('The policy does not have a version field.')

            self._name_and_version = "%s (version %s)" % (self._name, self._version)


    @staticmethod
    def _validate_layer_id(layer_id: Any) -> str:
        '''Returns the layer id if it is a non-empty string made of ASCII letters, digits, or hyphens; otherwise raises ValueError.'''
        if not isinstance(layer_id, str) or Policy._LAYER_ID_RE.fullmatch(layer_id) is None:
            raise ValueError('layer id must be a non-empty string containing only ASCII letters, digits, or hyphens: %r' % (layer_id,))
        return layer_id


    @staticmethod
    def _encode_layer_text(text: str) -> str:
        '''Base64-encodes plain policy text so it fits on a single line of the composition.'''
        return base64.b64encode(text.encode('utf-8')).decode('ascii').rstrip('=')


    @staticmethod
    def _decode_layer_text(text: str) -> str:
        '''Decodes base64-encoded plain policy text; raises ValueError on malformed input.'''
        try:
            # Restore any padding that _encode_layer_text() strips.
            padded = text + ('=' * (-len(text) % 4))
            return base64.b64decode(padded.encode('ascii'), validate=True).decode('utf-8')
        except (ValueError, UnicodeError) as e:
            raise ValueError('could not decode embedded layer policy text: %s' % str(e)) from e


    @staticmethod
    def _parse_compose_field(policy: 'Policy', key: str, val: str) -> None:  # pylint: disable=protected-access
        '''Collects one composition directive into the raw structures, validating its syntax.'''
        if key == Policy.COMPOSE_FLAG_KEY:
            if policy._compose_flag is not None:
                raise ValueError('duplicate compose directive')
            policy._compose_flag = val
        elif key.startswith(Policy.COMPOSE_LAYER_PREFIX):
            layer_id = key[len(Policy.COMPOSE_LAYER_PREFIX):]
            Policy._validate_layer_id(layer_id)
            if layer_id in policy._compose_layer_refs:
                raise ValueError('duplicate layer id: %s' % layer_id)
            try:
                content_index = int(val)
            except ValueError as e:
                raise ValueError('layer %s does not reference a valid content index: %s' % (layer_id, val)) from e
            policy._compose_layer_refs[layer_id] = content_index
        else:
            index_str = key[len(Policy.COMPOSE_CONTENT_PREFIX):]
            try:
                content_index = int(index_str)
            except ValueError as e:
                raise ValueError('invalid layer content index: %s' % index_str) from e
            if content_index in policy._compose_contents:
                raise ValueError('duplicate layer content index: %d' % content_index)
            policy._compose_contents[content_index] = val


    @staticmethod
    def _load_plain_policy_text(text: str, json_output: bool = False) -> 'Policy':
        '''Loads plain policy text, rejecting compositions and anything that is not a valid plain policy.'''
        plain = Policy(policy_data=text, json_output=json_output)
        if plain._is_composed:  # pylint: disable=protected-access
            raise ValueError('nested policies are not supported')
        return plain


    @staticmethod
    def _finalize_composition(policy: 'Policy') -> None:  # pylint: disable=protected-access
        '''Resolves the raw composition directives into validated, sorted (layer id, Policy) pairs.'''
        if policy._compose_flag is None:
            raise ValueError('composition is missing the compose directive')
        if len(policy._compose_flag) == 0:
            raise ValueError('composition name must be a non-empty string')
        if policy._plain_field_seen:
            raise ValueError('a composition cannot mix in plain policy fields')
        if len(policy._compose_layer_refs) == 0:
            raise ValueError('a composition must define at least one layer')

        # Every content index must be referenced by some layer; unreferenced content is a malformed composition.
        referenced = set(policy._compose_layer_refs.values())
        if referenced != set(policy._compose_contents.keys()):
            raise ValueError('composition contains layer content that is not referenced by any layer')

        layers: List[Tuple[str, 'Policy']] = []
        for layer_id in sorted(policy._compose_layer_refs.keys()):
            content_index = policy._compose_layer_refs[layer_id]
            if content_index not in policy._compose_contents:
                raise ValueError('layer %s references missing content index %d' % (layer_id, content_index))
            plain_text = Policy._decode_layer_text(policy._compose_contents[content_index])
            layers.append((layer_id, Policy._load_plain_policy_text(plain_text, json_output=policy._json_output)))

        # All layers must agree on direction; mixing client and server policies is not allowed.
        is_server = layers[0][1].is_server_policy()
        for layer_id, layer_policy in layers:
            if layer_policy.is_server_policy() != is_server:
                raise ValueError('all layers in a composition must be either client policies or server policies, but layer %s differs' % layer_id)

        policy._composed_layers = layers
        policy._is_composed = True
        policy._server_policy = is_server
        policy._name = policy._compose_flag
        # Plain fields are not meaningful on a composition; clear anything that slipped through.
        policy._version = None


    @staticmethod
    def compose(name: str, layers: Dict[str, str]) -> str:
        '''Combines several plain policy texts into one composition policy text, preserving each layer's id.

        Every layer is an independent plain policy; a target passes only if it passes every layer under that
        layer's own matching rules.  Errors reported by evaluation carry the ids of the layers that raised them.'''

        if not isinstance(name, str) or len(name) == 0:
            raise ValueError('composition name must be a non-empty string')
        if '\n' in name or '\r' in name:
            raise ValueError('composition name must not contain newlines')
        if not isinstance(layers, dict) or len(layers) == 0:
            raise ValueError('layers must be a non-empty dictionary mapping layer ids to plain policy text')

        # Validate every layer id up front (before sorting, since non-string keys are not sortable), then load each
        # plain policy to ensure it is valid and of the right kind.
        for layer_id in layers.keys():
            Policy._validate_layer_id(layer_id)
        ordered_ids = sorted(layers.keys())
        is_server: Optional[bool] = None
        for layer_id in ordered_ids:
            text = layers[layer_id]
            if not isinstance(text, str):
                raise ValueError('the policy text for layer %s must be a string' % layer_id)
            plain = Policy._load_plain_policy_text(text)
            if is_server is None:
                is_server = plain.is_server_policy()
            elif plain.is_server_policy() != is_server:
                raise ValueError('all layers in a composition must be either client policies or server policies, but layer %s differs' % layer_id)

        # Emit one content block per distinct policy text (in layer-id order), and one reference per layer.
        content_index_by_text: Dict[str, int] = {}
        contents: List[str] = []
        refs: List[Tuple[str, int]] = []
        for layer_id in ordered_ids:
            text = layers[layer_id]
            if text not in content_index_by_text:
                content_index_by_text[text] = len(contents)
                contents.append(text)
            refs.append((layer_id, content_index_by_text[text]))

        lines = ['#', '# Composed policy "%s"' % name, '#',
                 '# This file embeds the plain policy text of every layer, so it is self-contained.  Evaluation is',
                 '# unaffected by later changes to, or removal of, the files the layers were originally read from.',
                 '# Each error reported by evaluation is tagged with the layer ids that raised it.',
                 '#',
                 'compose = %s' % name]
        for index, text in enumerate(contents):
            lines.append('%s%d = %s' % (Policy.COMPOSE_CONTENT_PREFIX, index, Policy._encode_layer_text(text)))
        for layer_id, content_index in refs:
            lines.append('%s%s = %d' % (Policy.COMPOSE_LAYER_PREFIX, layer_id, content_index))
        lines.append('')

        return "\n".join(lines)


    def _append_error(self, mismatched_field: str, expected_required: Optional[List[str]], expected_optional: Optional[List[str]], actual: List[str]) -> None:
        if expected_required is None:
            expected_required = ['']
        if expected_optional is None:
            expected_optional = ['']
        self._errors.append({'mismatched_field': mismatched_field, 'expected_required': expected_required, 'expected_optional': expected_optional, 'actual': actual})


    def _normalize_hostkey_sizes(self) -> None:
        '''Normalizes the self._hostkey_sizes structure to ensure all required fields are present.'''

        if self._hostkey_sizes is not None:
            for host_key_type in self._hostkey_sizes:
                if 'ca_key_type' not in self._hostkey_sizes[host_key_type]:
                    self._hostkey_sizes[host_key_type]['ca_key_type'] = ''
                if 'ca_key_size' not in self._hostkey_sizes[host_key_type]:
                    self._hostkey_sizes[host_key_type]['ca_key_size'] = 0
                if 'raw_hostkey_bytes' not in self._hostkey_sizes[host_key_type]:
                    self._hostkey_sizes[host_key_type]['raw_hostkey_bytes'] = b''


    @staticmethod
    def create(source: Optional[str], banner: Optional['Banner'], kex: Optional['SSH2_Kex'], client_audit: bool) -> str:
        '''Creates a policy based on a server configuration.  Returns a string.'''

        today = date.today().strftime('%Y/%m/%d')
        compressions = None
        host_keys = None
        kex_algs = None
        ciphers = None
        macs = None
        dh_modulus_sizes_str = ''
        client_policy_str = ''
        host_keys_json = ''

        if client_audit:
            client_policy_str = "\n# Set to true to signify this is a policy for clients, not servers.\nclient policy = true\n"

        if kex is not None:
            if kex.server.compression is not None:
                compressions = ', '.join(kex.server.compression)
            if kex.key_algorithms is not None:
                host_keys = ', '.join(kex.key_algorithms)
            if kex.kex_algorithms is not None:
                kex_algs = ', '.join(kex.kex_algorithms)
            if kex.server.encryption is not None:
                ciphers = ', '.join(kex.server.encryption)
            if kex.server.mac is not None:
                macs = ', '.join(kex.server.mac)

            if kex.host_keys():

                # Make a deep copy of the host keys dict, then delete all the raw hostkey bytes from the copy.
                host_keys_trimmed = copy.deepcopy(kex.host_keys())
                for hostkey_alg in host_keys_trimmed:
                    del host_keys_trimmed[hostkey_alg]['raw_hostkey_bytes']

                    # Delete the CA signature if any of its fields are empty.
                    if host_keys_trimmed[hostkey_alg]['ca_key_type'] == '' or host_keys_trimmed[hostkey_alg]['ca_key_size'] == 0:
                        del host_keys_trimmed[hostkey_alg]['ca_key_type']
                        del host_keys_trimmed[hostkey_alg]['ca_key_size']

                host_keys_json = "\n# Dictionary containing all host key and size information.  Optionally contains the certificate authority's signature algorithm ('ca_key_type') and signature length ('ca_key_size'), if any.\nhost_key_sizes = %s\n" % json.dumps(host_keys_trimmed)

            if kex.dh_modulus_sizes():
                dh_modulus_sizes_str = "\n# Group exchange DH modulus sizes.\ndh_modulus_sizes = %s\n" % json.dumps(kex.dh_modulus_sizes())


        policy_data = '''#
# Custom policy based on %s (created on %s)
#
%s
# The name of this policy (displayed in the output during scans).  Must be in quotes.
name = "Custom Policy (based on %s on %s)"

# The version of this policy (displayed in the output during scans).  Not parsed, and may be any value, including strings.
version = 1

# When false, host keys, kex, ciphers, and MAC lists must match exactly.  When true, the target host may support a subset of the specified algorithms and/or algorithms may appear in a different order; this feature is useful for specifying a baseline and allowing some hosts the option to implement stricter controls.  A value of true automatically sets "allow_hostkey_subset_and_reordering" to true as well.
allow_algorithm_subset_and_reordering = false

# When false, the host key list must match exactly.  When true, the target host may support a subset of the specified host keys and/or the keys may appear in a different order.
allow_hostkey_subset_and_reordering = true

# When false, host keys, CA keys, and Diffie-Hellman key sizes must exactly match what's specified in this policy.  When true, target systems are allowed to have larger keys; this feature is useful for specifying a baseline and allowing some hosts the option to implement stricter controls.
allow_larger_keys = false

# The banner that must match exactly.  Commented out to ignore banners, since minor variability in the banner is sometimes normal.
# banner = "%s"

# The compression options that must match exactly (order matters).  Commented out to ignore by default.
# compressions = %s
%s%s
# The host key types that must match exactly (order matters).
host keys = %s

# Host key types that may optionally appear.
#optional host keys = ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com

# The key exchange algorithms that must match exactly (order matters).
key exchanges = %s

# The ciphers that must match exactly (order matters).
ciphers = %s

# The MACs that must match exactly (order matters).
macs = %s
''' % (source, today, client_policy_str, source, today, banner, compressions, host_keys_json, dh_modulus_sizes_str, host_keys, kex_algs, ciphers, macs)

        return policy_data


    @staticmethod
    def _validate_cipher_order_direction(direction: str, cipher_list: Any) -> List[str]:
        '''Validates one observed or configured direction: it must be a non-empty list of unique, non-empty strings.'''

        if not isinstance(cipher_list, list) or len(cipher_list) == 0:
            raise ValueError('cipher order for direction %s must be a non-empty list' % direction)

        seen: Set[str] = set()
        normalized: List[str] = []
        for cipher in cipher_list:
            if not isinstance(cipher, str) or len(cipher) == 0:
                raise ValueError('cipher order entries for direction %s must be non-empty strings' % direction)
            if cipher in seen:
                raise ValueError('cipher order for direction %s contains a duplicate entry: %s' % (direction, cipher))
            seen.add(cipher)
            normalized.append(cipher)

        return normalized


    @staticmethod
    def _build_cipher_order_graph(direction: str, observations: List[Any]) -> Dict[str, Set[str]]:
        '''Builds the directed graph of ordering constraints for one direction (an edge a -> b means a must precede b).'''

        graph: Dict[str, Set[str]] = {}
        for observation in observations:
            if not isinstance(observation, dict):
                raise ValueError('each observation must be a dictionary containing both cipher order directions')
            if direction not in observation:
                raise ValueError('observation is missing cipher order direction: %s' % direction)

            cipher_list = Policy._validate_cipher_order_direction(direction, observation[direction])

            for cipher in cipher_list:
                if cipher not in graph:
                    graph[cipher] = set()

            # Adjacent entries suffice: transitivity covers the remaining relationships.
            for i in range(1, len(cipher_list)):
                graph[cipher_list[i - 1]].add(cipher_list[i])

        return graph


    @staticmethod
    def _topological_cipher_order(direction: str, graph: Dict[str, Set[str]]) -> List[str]:
        '''Returns a deterministic total ordering of the graph, or raises ValueError if it contains a cycle.'''

        indegree: Dict[str, int] = {cipher: 0 for cipher in graph}
        for successors in graph.values():
            for successor in successors:
                indegree[successor] += 1

        # A heap makes the output independent of the order in which observations were supplied.
        heap = [cipher for cipher, degree in indegree.items() if degree == 0]
        heapq.heapify(heap)
        ordered: List[str] = []

        while len(heap) > 0:
            cipher = heapq.heappop(heap)
            ordered.append(cipher)
            for successor in graph[cipher]:
                indegree[successor] -= 1
                if indegree[successor] == 0:
                    heapq.heappush(heap, successor)

        if len(ordered) != len(graph):
            raise ValueError('cipher order for direction %s contains a cycle' % direction)

        return ordered


    @staticmethod
    def create_cipher_order(name: str, observations: List[Dict[str, List[str]]]) -> str:
        '''Merges the cipher_order dictionaries of one or more build_struct() reports into loadable policy text.

        Ordering relationships are accumulated across every report (and across calls via the merged output), and
        the resulting approved set and ordering are independent of how the reports were ordered or repeated.'''

        if not isinstance(name, str) or re.fullmatch(r'[A-Za-z0-9-]+', name) is None:
            raise ValueError('cipher order policy name must be a non-empty string containing only alphanumeric characters and hyphens: %r' % name)
        if not isinstance(observations, list) or len(observations) == 0:
            raise ValueError('at least one cipher order observation must be provided')
        for observation in observations:
            if not isinstance(observation, dict):
                raise ValueError('each cipher order observation must be a dictionary with both directions')
            if set(observation.keys()) != set(Policy.CIPHER_ORDER_DIRECTIONS):
                raise ValueError('each cipher order observation must contain exactly the client_to_server and server_to_client directions')

        ordered_directions: Dict[str, List[str]] = {}
        for direction in Policy.CIPHER_ORDER_DIRECTIONS:
            graph = Policy._build_cipher_order_graph(direction, observations)
            ordered_directions[direction] = Policy._topological_cipher_order(direction, graph)

        policy_data = '''#
# Cipher order policy "%s"
#
# The name of this policy (displayed in the output during scans).  Must be in quotes.
name = "%s"

# The version of this policy.  Not parsed, and may be any value, including strings.
version = 1

# The approved cipher algorithms and their required ordering for the client-to-server direction.  A target may implement a subset of this list, but the algorithms it does offer must remain in this order.
cipher_order.client_to_server = %s

# The approved cipher algorithms and their required ordering for the server-to-client direction.  A target may implement a subset of this list, but the algorithms it does offer must remain in this order.
cipher_order.server_to_client = %s
''' % (name, name, ', '.join(ordered_directions[Policy.CIPHER_ORDER_DIRECTIONS[0]]), ', '.join(ordered_directions[Policy.CIPHER_ORDER_DIRECTIONS[1]]))

        return policy_data


    @staticmethod
    def _cipher_order_matches(approved: List[str], actual: List[str]) -> bool:
        '''Returns True if the actual cipher list is a valid, in-order subset of the approved list.'''

        # The actual list must be non-empty, contain no duplicates, and only use approved names.
        if len(actual) == 0 or len(set(actual)) != len(actual):
            return False
        approved_set = set(approved)
        for cipher in actual:
            if cipher not in approved_set:
                return False

        # Every remaining algorithm must keep its approved position, even if intervening algorithms are missing.
        positions = {cipher: i for i, cipher in enumerate(approved)}
        previous_position = -1
        for cipher in actual:
            current_position = positions[cipher]
            if current_position <= previous_position:
                return False
            previous_position = current_position

        return True


    def evaluate(self, banner: Optional['Banner'], kex: Optional['SSH2_Kex']) -> Tuple[bool, List[Dict[str, str]], str]:
        '''Evaluates a server configuration against this policy.  Returns a tuple of a boolean (True if server adheres to policy) and an array of strings that holds error messages.'''

        # Errors are per-evaluation: repeated or interleaved evaluations of the same policy never accumulate stale results.
        self._errors = []

        if self._is_composed:
            return self._evaluate_composed(banner, kex)

        ret = True

        banner_str = str(banner)
        if (self._banner is not None) and (banner_str != self._banner):
            ret = False
            self._append_error('Banner', [self._banner], None, [banner_str])

        # All subsequent tests require a valid kex, so end here if we don't have one.
        if kex is None:
            # A missing kex fails every enabled cipher order direction.
            if self._cipher_order is not None:
                ret = False
                for direction in Policy.CIPHER_ORDER_DIRECTIONS:
                    self._append_error('cipher_order.%s' % direction, self._cipher_order[direction], None, [])
            error_list, error_str = self._get_errors()
            return ret, error_list, error_str

        if (self._compressions is not None) and (kex.server.compression != self._compressions):
            ret = False
            self._append_error('Compression', self._compressions, None, kex.server.compression)

        # If a list of optional host keys was given in the policy, remove any of its entries from the list retrieved from the server.  This allows us to do an exact comparison with the expected list below.
        pruned_host_keys = kex.key_algorithms
        if self._optional_host_keys is not None:
            pruned_host_keys = [x for x in kex.key_algorithms if x not in self._optional_host_keys]

        # Check host keys.
        if self._host_keys is not None:
            # If the policy allows subsets and re-ordered algorithms...
            if self._allow_hostkey_subset_and_reordering:
                for hostkey_t in kex.key_algorithms:
                    if hostkey_t not in self._host_keys:
                        ret = False
                        self._append_error('Host keys', self._host_keys, self._optional_host_keys, kex.key_algorithms)
                        break
            # The policy requires exact matching of algorithms.
            elif pruned_host_keys != self._host_keys:
                ret = False
                self._append_error('Host keys', self._host_keys, self._optional_host_keys, kex.key_algorithms)

        # Check host key sizes.
        if self._hostkey_sizes is not None:
            hostkey_types = list(self._hostkey_sizes.keys())
            hostkey_types.sort()  # Sorted to make testing output repeatable.
            for hostkey_type in hostkey_types:
                expected_hostkey_size = cast(int, self._hostkey_sizes[hostkey_type]['hostkey_size'])
                server_host_keys = kex.host_keys()
                if hostkey_type in server_host_keys:
                    actual_hostkey_size = cast(int, server_host_keys[hostkey_type]['hostkey_size'])
                    if (self._allow_larger_keys and actual_hostkey_size < expected_hostkey_size) or \
                       (not self._allow_larger_keys and actual_hostkey_size != expected_hostkey_size):
                        ret = False
                        self._append_error('Host key (%s) sizes' % hostkey_type, [str(expected_hostkey_size)], None, [str(actual_hostkey_size)])

                    # If we have expected CA signatures set, check them against what the server returned.
                    if self._hostkey_sizes is not None and len(cast(str, self._hostkey_sizes[hostkey_type]['ca_key_type'])) > 0 and cast(int, self._hostkey_sizes[hostkey_type]['ca_key_size']) > 0:
                        expected_ca_key_type = cast(str, self._hostkey_sizes[hostkey_type]['ca_key_type'])
                        expected_ca_key_size = cast(int, self._hostkey_sizes[hostkey_type]['ca_key_size'])
                        actual_ca_key_type = cast(str, server_host_keys[hostkey_type]['ca_key_type'])
                        actual_ca_key_size = cast(int, server_host_keys[hostkey_type]['ca_key_size'])

                        # Ensure that the CA signature type is what's expected (i.e.: the server doesn't have an RSA sig when we're expecting an ED25519 sig).
                        if actual_ca_key_type != expected_ca_key_type:
                            ret = False
                            self._append_error('CA signature type', [expected_ca_key_type], None, [actual_ca_key_type])
                        # Ensure that the actual and expected signature sizes match.
                        elif (self._allow_larger_keys and actual_ca_key_size < expected_ca_key_size) or \
                             (not self._allow_larger_keys and actual_ca_key_size != expected_ca_key_size):
                            ret = False
                            self._append_error('CA signature size (%s)' % actual_ca_key_type, [str(expected_ca_key_size)], None, [str(actual_ca_key_size)])

        # Check key exchanges.
        if self._kex is not None:
            # If the policy allows subsets and re-ordered algorithms...
            if self._allow_algorithm_subset_and_reordering:
                for kex_t in kex.kex_algorithms:
                    if kex_t not in self._kex:
                        ret = False
                        self._append_error('Key exchanges', self._kex, None, kex.kex_algorithms)
                        break
                # If kex-strict-?-v00@openssh.com is in the policy (i.e. the Terrapin vulnerability countermeasure), then it must appear in the server's list, regardless of the "allow_algorithm_subset_and_reordering" flag.
                if ('kex-strict-s-v00@openssh.com' in self._kex and 'kex-strict-s-v00@openssh.com' not in kex.kex_algorithms) or \
                   ('kex-strict-c-v00@openssh.com' in self._kex and 'kex-strict-c-v00@openssh.com' not in kex.kex_algorithms):
                    ret = False
                    self._append_error('Key exchanges', self._kex, None, kex.kex_algorithms)

            # The policy requires exact matching of algorithms.
            elif kex.kex_algorithms != self._kex:
                ret = False
                self._append_error('Key exchanges', self._kex, None, kex.kex_algorithms)

        # Checking Ciphers
        if self._ciphers is not None:
            # If the policy allows subsets and re-ordered algorithms...
            if self._allow_algorithm_subset_and_reordering:
                for cipher_t in kex.server.encryption:
                    if cipher_t not in self._ciphers:
                        ret = False
                        self._append_error('Ciphers', self._ciphers, None, kex.server.encryption)
                        break
            # The policy requires exact matching of algorithms.
            elif kex.server.encryption != self._ciphers:
                ret = False
                self._append_error('Ciphers', self._ciphers, None, kex.server.encryption)

        # Checking MACs
        if self._macs is not None:
            # If the policy allows subsets and re-ordered algorithms...
            if self._allow_algorithm_subset_and_reordering:
                for mac_t in kex.server.mac:
                    if mac_t not in self._macs:
                        ret = False
                        self._append_error('MACs', self._macs, None, kex.server.mac)
                        break
            # The policy requires exact matching of algorithms.
            elif kex.server.mac != self._macs:
                ret = False
                self._append_error('MACs', self._macs, None, kex.server.mac)

        # Checking cipher order in both directions.
        if self._cipher_order is not None:
            direction_lists = (
                (Policy.CIPHER_ORDER_DIRECTIONS[0], kex.client.encryption),
                (Policy.CIPHER_ORDER_DIRECTIONS[1], kex.server.encryption),
            )
            for direction, actual_ciphers in direction_lists:
                if not Policy._cipher_order_matches(self._cipher_order[direction], actual_ciphers):
                    ret = False
                    self._append_error('cipher_order.%s' % direction, self._cipher_order[direction], None, actual_ciphers)

        if self._dh_modulus_sizes is not None:
            dh_modulus_types = list(self._dh_modulus_sizes.keys())
            dh_modulus_types.sort()  # Sorted to make testing output repeatable.
            for dh_modulus_type in dh_modulus_types:
                expected_dh_modulus_size = self._dh_modulus_sizes[dh_modulus_type]
                if dh_modulus_type in kex.dh_modulus_sizes():
                    actual_dh_modulus_size = kex.dh_modulus_sizes()[dh_modulus_type]
                    if (self._allow_larger_keys and actual_dh_modulus_size < expected_dh_modulus_size) or \
                       (not self._allow_larger_keys and actual_dh_modulus_size != expected_dh_modulus_size):
                        ret = False
                        self._append_error('Group exchange (%s) modulus sizes' % dh_modulus_type, [str(expected_dh_modulus_size)], None, [str(actual_dh_modulus_size)])

        error_list, error_str = self._get_errors()
        return ret, error_list, error_str


    def _format_error(self, e: Dict[str, Any]) -> str:
        '''Returns the human-readable text for a single error struct, honoring this policy's matching rules.'''

        all_subset_and_reordering_semicolon = "; subset and/or reordering allowed" if self._allow_algorithm_subset_and_reordering else "; exact match"
        all_subset_and_reordering_parens = " (subset and/or reordering allowed)" if self._allow_algorithm_subset_and_reordering else ""
        hostkey_subset_and_reordering_semicolon = "; subset and/or reordering allowed" if self._allow_hostkey_subset_and_reordering else "; exact match"
        hostkey_subset_and_reordering_parens = " (subset and/or reordering allowed)" if self._allow_hostkey_subset_and_reordering else ""

        subset_and_reordering_semicolon = hostkey_subset_and_reordering_semicolon if e["mismatched_field"] == "Host keys" else all_subset_and_reordering_semicolon
        subset_and_reordering_parens = hostkey_subset_and_reordering_parens if e["mismatched_field"] == "Host keys" else all_subset_and_reordering_parens

        e_str = "  * %s did not match.\n" % e['mismatched_field']

        if ('expected_optional' in e) and (e['expected_optional'] != ['']):
            e_str += "    - Expected (required%s): %s\n    - Expected (optional): %s\n" % (subset_and_reordering_semicolon, Policy._normalize_error_field(e['expected_required']), Policy._normalize_error_field(e['expected_optional']))
            spacer = '              '
        else:
            e_str += "    - Expected%s: %s\n" % (subset_and_reordering_parens, Policy._normalize_error_field(e['expected_required']))
            spacer = '   '
        e_str += "    - Actual:%s%s\n" % (spacer, Policy._normalize_error_field(e['actual']))

        return e_str


    def _get_errors(self) -> Tuple[List[Any], str]:
        '''Returns the list of errors, along with the string representation of those errors.'''

        error_list = []
        for e in self._errors:
            error_list.append(self._format_error(e))

        error_list.sort()  # To ensure repeatable results for testing.

        error_str = ''
        if len(error_list) > 0:
            error_str = "\n".join(error_list)

        return self._errors, error_str


    @staticmethod
    def _error_identity(e: Dict[str, Any]) -> Tuple[Any, ...]:
        '''Returns a hashable key that is equal for two error structs only when their content is identical.'''
        return (e.get('mismatched_field'), tuple(e.get('expected_required') or ['']), tuple(e.get('expected_optional') or ['']), tuple(e.get('actual') or []))


    def _evaluate_composed(self, banner: Optional['Banner'], kex: Optional['SSH2_Kex']) -> Tuple[bool, List[Any], str]:
        '''Evaluates each layer against the target, merging identical errors and recording the layers that raised them.'''

        ret = True

        # Errors keyed by an identity that is equal only when the structured content is identical.  Layers are
        # visited in sorted layer-id order, so the merged result never depends on the order layers were supplied.
        merged: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        formatted: Dict[Tuple[Any, ...], str] = {}

        for layer_id, layer_policy in self._composed_layers:
            layer_passed, layer_errors, _ = layer_policy.evaluate(banner, kex)
            if not layer_passed:
                ret = False
            for e in layer_errors:
                identity = Policy._error_identity(e)
                if identity not in merged:
                    merged_error: Dict[str, Any] = {k: v for k, v in e.items() if k != 'layers'}
                    merged_error['layers'] = []
                    merged[identity] = merged_error
                    formatted[identity] = layer_policy._format_error(e)  # pylint: disable=protected-access
                cast(List[str], merged[identity]['layers']).append(layer_id)

        # Sort each error's layer list, annotate its text with those layers, and sort the final output for repeatability.
        entries: List[Tuple[str, Dict[str, Any]]] = []
        for identity, merged_error in merged.items():
            # A single layer may raise the same error more than once; list each layer only once.
            merged_error['layers'] = sorted(set(cast(List[str], merged_error['layers'])))
            layers_line = "    - Layers: %s\n" % ", ".join(cast(List[str], merged_error['layers']))
            entries.append((formatted[identity] + layers_line, merged_error))

        entries.sort(key=lambda item: item[0])
        error_list = [entry[1] for entry in entries]
        error_str = "\n".join(entry[0] for entry in entries)

        self._errors = error_list
        return ret, error_list, error_str


    def get_name_and_version(self) -> str:
        '''Returns a string of this Policy's name and version.'''
        return self._name_and_version


    def is_outdated_builtin_policy(self) -> bool:
        '''Returns True if this is a built-in policy that has a more recent version available than currently selected.'''
        return self._updated_builtin_policy_available


    def is_server_policy(self) -> bool:
        '''Returns True if this is a server policy, or False if this is a client policy.'''
        return self._server_policy


    @staticmethod
    def list_builtin_policies(verbose: bool) -> Tuple[List[str], List[str]]:
        '''Returns two lists: a list of names of built-in server policies, and a list of names of built-in client policies, respectively.'''
        server_policy_descriptions = []
        client_policy_descriptions = []

        latest_server_policies: Dict[str, Dict[str, Union[int, str]]] = {}
        latest_client_policies: Dict[str, Dict[str, Union[int, str]]] = {}
        for policy_name, policy in BUILTIN_POLICIES.items():

            # If not in verbose mode, only store the latest version of each policy.
            if not verbose:
                policy_description = "\"{:s}\"".format(policy_name)

                # Truncate the version off the policy name and obtain the version as an integer. (i.e.: "Platform X (version 3)" -> "Platform X", 3
                policy_name_no_version = ""
                version = 0
                version_pos = policy_name.find(" (version ")
                if version_pos != -1:
                    policy_name_no_version = policy_name[0:version_pos]
                    version = int(cast(str, policy['version']))  # Unit tests guarantee this to be parseable as an int.

                d = latest_server_policies if policy['server_policy'] else latest_client_policies
                if policy_name_no_version not in d:
                    d[policy_name_no_version] = {}
                    d[policy_name_no_version]['latest_version'] = version
                    d[policy_name_no_version]['description'] = policy_description
                elif version > cast(int, d[policy_name_no_version]['latest_version']):  # If an updated version of the policy was found, replace the old one.
                    d[policy_name_no_version]['latest_version'] = version
                    d[policy_name_no_version]['description'] = policy_description
            else:  # In verbose mode, return all policy versions.
                policy_description = "\"{:s}\": {:s}".format(policy_name, policy['changelog'])
                if policy['server_policy']:
                    server_policy_descriptions.append(policy_description)
                else:
                    client_policy_descriptions.append(policy_description)

        # Now that we have references to the latest policies only, add their full descriptions to the lists for returning.
        if not verbose:
            for _, dd in latest_server_policies.items():
                server_policy_descriptions.append(cast(str, dd['description']))

            for _, dd in latest_client_policies.items():
                client_policy_descriptions.append(cast(str, dd['description']))

        # Sort the lists for better readability.
        server_policy_descriptions.sort()
        client_policy_descriptions.sort()
        return server_policy_descriptions, client_policy_descriptions


    @staticmethod
    def load_builtin_policy(policy_name: str, json_output: bool = False) -> Optional['Policy']:
        '''Returns a Policy with the specified built-in policy name loaded, or None if no policy of that name exists.'''
        p = None
        if policy_name in BUILTIN_POLICIES:
            policy_struct = BUILTIN_POLICIES[policy_name]
            p = Policy(manual_load=True, json_output=json_output)
            policy_name_without_version = policy_name[0:policy_name.rfind(' (')]
            p._name = policy_name_without_version  # pylint: disable=protected-access
            p._version = cast(str, policy_struct['version'])  # pylint: disable=protected-access
            p._banner = cast(Optional[str], policy_struct['banner'])  # pylint: disable=protected-access
            p._compressions = cast(Optional[List[str]], policy_struct['compressions'])  # pylint: disable=protected-access
            p._host_keys = cast(Optional[List[str]], policy_struct['host_keys'])  # pylint: disable=protected-access
            p._optional_host_keys = cast(Optional[List[str]], policy_struct['optional_host_keys'])  # pylint: disable=protected-access
            p._kex = cast(Optional[List[str]], policy_struct['kex'])  # pylint: disable=protected-access
            p._ciphers = cast(Optional[List[str]], policy_struct['ciphers'])  # pylint: disable=protected-access
            p._macs = cast(Optional[List[str]], policy_struct['macs'])  # pylint: disable=protected-access
            p._hostkey_sizes = cast(Optional[Dict[str, Dict[str, Union[int, str, bytes]]]], policy_struct['hostkey_sizes'])  # pylint: disable=protected-access
            p._dh_modulus_sizes = cast(Optional[Dict[str, int]], policy_struct['dh_modulus_sizes'])  # pylint: disable=protected-access
            p._server_policy = cast(bool, policy_struct['server_policy'])  # pylint: disable=protected-access
            p._name_and_version = "%s (version %s)" % (p._name, p._version)  # pylint: disable=protected-access
            p._allow_hostkey_subset_and_reordering = cast(bool, policy_struct['allow_hostkey_subset_and_reordering']) if 'allow_hostkey_subset_and_reordering' in policy_struct else False  # pylint: disable=protected-access

            # Ensure this struct has all the necessary fields.
            p._normalize_hostkey_sizes()  # pylint: disable=protected-access

        # Now check if an updated version of the requested policy exists.  If so, set a warning for the user.
        if p is not None and p._version is not None:  # pylint: disable=protected-access
            next_version = str(int(p._version) + 1)  # pylint: disable=protected-access
            name_version_pos = policy_name.find("(version ")
            next_version_name = policy_name[0:name_version_pos] + "(version %s)" % next_version
            if next_version_name in BUILTIN_POLICIES:
                p._updated_builtin_policy_available = True  # pylint: disable=protected-access

        return p


    @staticmethod
    def _normalize_error_field(field: List[str]) -> Any:
        '''If field is an array with a string parsable as an integer, return that integer.  Otherwise, return the field joined with commas.'''
        if len(field) == 1:
            try:
                return int(field[0])
            except ValueError:
                return field[0]
        else:
            return ', '.join(field)


    def __str__(self) -> str:
        undefined = '{undefined}'

        name = undefined
        version = undefined
        banner = undefined
        compressions_str = undefined
        host_keys_str = undefined
        optional_host_keys_str = undefined
        kex_str = undefined
        ciphers_str = undefined
        macs_str = undefined
        hostkey_sizes_str = undefined
        dh_modulus_sizes_str = undefined


        if self._name is not None:
            name = '[%s]' % self._name
        if self._version is not None:
            version = '[%s]' % self._version
        if self._banner is not None:
            banner = '[%s]' % self._banner

        if self._compressions is not None:
            compressions_str = ', '.join(self._compressions)
        if self._host_keys is not None:
            host_keys_str = ', '.join(self._host_keys)
        if self._optional_host_keys is not None:
            optional_host_keys_str = ', '.join(self._optional_host_keys)
        if self._kex is not None:
            kex_str = ', '.join(self._kex)
        if self._ciphers is not None:
            ciphers_str = ', '.join(self._ciphers)
        if self._macs is not None:
            macs_str = ', '.join(self._macs)
        if self._hostkey_sizes is not None:
            hostkey_sizes_str = str(self._hostkey_sizes)
        if self._dh_modulus_sizes is not None:
            dh_modulus_sizes_str = str(self._dh_modulus_sizes)

        return "Name: %s\nVersion: %s\nAllow Algorithm Subset and/or Reordering: %r\nAllow Host Key Subset and/or Reordering: %r\nBanner: %s\nCompressions: %s\nHost Keys: %s\nOptional Host Keys: %s\nKey Exchanges: %s\nCiphers: %s\nMACs: %s\nHost Key Sizes: %s\nDH Modulus Sizes: %s\nServer Policy: %r" % (name, version, self._allow_algorithm_subset_and_reordering, self._allow_hostkey_subset_and_reordering, banner, compressions_str, host_keys_str, optional_host_keys_str, kex_str, ciphers_str, macs_str, hostkey_sizes_str, dh_modulus_sizes_str, self._server_policy)


    def __getstate__(self) -> Dict[str, Any]:
        '''Called when pickling this object.  The file descriptor isn't serializable, so we'll remove it from the state and include a string representation.'''

        state = self.__dict__.copy()

        if state['_warning_target'] == sys.stdout:
            state['_warning_target_type'] = 'stdout'
        else:
            state['_warning_target_type'] = 'stderr'

        del state['_warning_target']
        return state


    def __setstate__(self, state: Dict[str, Any]) -> None:
        '''Called when unpickling this object.  Based on the string representation of the file descriptor, we'll restore the right handle.'''

        if state['_warning_target_type'] == 'stdout':
            state['_warning_target'] = sys.stdout
        else:
            state['_warning_target'] = sys.stderr

        del state['_warning_target_type']
        self.__dict__.update(state)
