#!/usr/bin/python
from __future__ import absolute_import, division, print_function
# Copyright 2019-2024 Fortinet, Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

__metaclass__ = type

ANSIBLE_METADATA = {'status': ['preview'],
                    'supported_by': 'community',
                    'metadata_version': '1.1'}

DOCUMENTATION = '''
---
module: fmgd_router_bgp_rpkiserver
short_description: BGP RPKI server table.
version_added: "1.3.0"
extends_documentation_fragment:
  - fortinet.fmgdevice.general
  - fortinet.fmgdevice.general.full_crud
options:
  device:
    description: The parameter (device) in requested url.
    type: str
    required: true
  vdom:
    description: The parameter (vdom) in requested url.
    type: str
    required: true
  router_bgp_rpkiserver:
    description: The top level parameters set.
    required: false
    type: dict
    suboptions:
      addr:
        type: str
        description: IPv4 address or FQDN of the server.
      connect_timer:
        aliases: ['connect-timer']
        type: int
        description: RPKI connect timer interval in seconds
      expire_interval:
        aliases: ['expire-interval']
        type: int
        description: RPKI expire interval in seconds
      name:
        type: str
        description: Name.
        required: true
      port:
        type: int
        description: RPKI server port.
      preference:
        type: int
        description: RPKI cache server preference.
      refresh_interval:
        aliases: ['refresh-interval']
        type: int
        description: RPKI refresh interval in seconds
      retry_interval:
        aliases: ['retry-interval']
        type: int
        description: RPKI retry interval in seconds
      shutdown:
        type: str
        description: Enable/disable shutdown of this server.
        choices: ['disable', 'enable']
      transport:
        type: str
        description: Transport Layer Protocol.
        choices: ['TCP']
'''

EXAMPLES = '''
- name: Example playbook (generated based on argument schema)
  hosts: fortimanagers
  connection: httpapi
  gather_facts: false
  tasks:
    - name: BGP RPKI server table.
      fortinet.fmgdevice.fmgd_router_bgp_rpkiserver:
        # workspace_locking_adom: <global or your adom name>
        device: <your own value>
        vdom: <your own value>
        state: present # <value in [present, absent]>
        router_bgp_rpkiserver:
          name: "your value" # Required variable, string
          # addr: <string>
          # connect_timer: <integer>
          # expire_interval: <integer>
          # port: <integer>
          # preference: <integer>
          # refresh_interval: <integer>
          # retry_interval: <integer>
          # shutdown: <value in [disable, enable]>
          # transport: <value in [TCP]>
'''

RETURN = '''
meta:
  description: The result of the request.
  type: dict
  returned: always
  contains:
    request_url:
      description: The full url requested.
      returned: always
      type: str
      sample: /sys/login/user
    response_code:
      description: The status of api request.
      returned: always
      type: int
      sample: 0
    response_data:
      description: The api response.
      type: list
      returned: always
    response_message:
      description: The descriptive message of the api response.
      type: str
      returned: always
      sample: OK.
    system_information:
      description: The information of the target system.
      type: dict
      returned: always
rc:
  description: The status the request.
  type: int
  returned: always
  sample: 0
version_check_warning:
  description: Warning if the parameters used in the playbook are not supported by the current FortiManager version.
  type: list
  returned: complex
'''
from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.connection import Connection
from ansible_collections.fortinet.fmgdevice.plugins.module_utils.napi import NAPIManager, check_galaxy_version, check_parameter_bypass
from ansible_collections.fortinet.fmgdevice.plugins.module_utils.common import get_module_arg_spec


def main():
    urls_list = [
        '/pm/config/device/{device}/vdom/{vdom}/router/bgp/rpki-server'
    ]
    module_arg_spec = {
        'device': {'required': True, 'type': 'str'},
        'vdom': {'required': True, 'type': 'str'},
        'router_bgp_rpkiserver': {
            'type': 'dict', 'v_range': [['8.0.1', '']],
            'options': {
                'addr': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'connect-timer': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'expire-interval': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'name': {'v_range': [['8.0.1', '']], 'required': True, 'type': 'str'},
                'port': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'preference': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'refresh-interval': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'retry-interval': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'shutdown': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'transport': {'v_range': [['8.0.1', '']], 'choices': ['TCP'], 'type': 'str'}
            }
        }
    }

    module_option_spec = get_module_arg_spec('full crud')
    module_arg_spec.update(module_option_spec)
    check_galaxy_version(module_arg_spec)
    module = AnsibleModule(argument_spec=check_parameter_bypass(module_arg_spec, 'router_bgp_rpkiserver'),
                           supports_check_mode=True)
    if not module._socket_path:
        module.fail_json(msg='MUST RUN IN HTTPAPI MODE')
    connection = Connection(module._socket_path)
    fmgd = NAPIManager('full crud', module_arg_spec, urls_list,
                       'name', 'data', module, connection)
    fmgd.process_crud()
    module.exit_json(meta=module.params)


if __name__ == '__main__':
    main()
