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
module: fmgd_system_cwmp
short_description: Configure CPE WAN Management Protocol
version_added: "1.3.0"
extends_documentation_fragment:
  - fortinet.fmgdevice.general
  - fortinet.fmgdevice.general.partial_crud
options:
  device:
    description: The parameter (device) in requested url.
    type: str
    required: true
  system_cwmp:
    description: The top level parameters set.
    required: false
    type: dict
    suboptions:
      acs_url:
        aliases: ['acs-url']
        type: str
        description: ACS server URL or IP address.
      connection_request_password:
        aliases: ['connection-request-password']
        type: list
        elements: str
        description: ACS connection request password.
      connection_request_username:
        aliases: ['connection-request-username']
        type: str
        description: ACS connection request username.
      local_interface:
        aliases: ['local-interface']
        type: list
        elements: str
        description: Local interface.
      password:
        type: list
        elements: str
        description: ACS server password.
      periodic_inform_interval:
        aliases: ['periodic-inform-interval']
        type: int
        description: Periodic inform interval in seconds
      status:
        type: str
        description: Enable/disable CPE WAN Management Protocol
        choices: ['disable', 'enable']
      username:
        type: str
        description: ACS server username.
'''

EXAMPLES = '''
- name: Example playbook (generated based on argument schema)
  hosts: fortimanagers
  connection: httpapi
  gather_facts: false
  tasks:
    - name: Configure CPE WAN Management Protocol
      fortinet.fmgdevice.fmgd_system_cwmp:
        # workspace_locking_adom: <global or your adom name>
        device: <your own value>
        system_cwmp:
          # acs_url: <string>
          # connection_request_password: <list or string>
          # connection_request_username: <string>
          # local_interface: <list or string>
          # password: <list or string>
          # periodic_inform_interval: <integer>
          # status: <value in [disable, enable]>
          # username: <string>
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
        '/pm/config/device/{device}/global/system/cwmp'
    ]
    module_arg_spec = {
        'device': {'required': True, 'type': 'str'},
        'system_cwmp': {
            'type': 'dict', 'v_range': [['8.0.1', '']],
            'options': {
                'acs-url': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'connection-request-password': {'v_range': [['8.0.1', '']], 'no_log': True, 'type': 'list', 'elements': 'str'},
                'connection-request-username': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'local-interface': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                'password': {'v_range': [['8.0.1', '']], 'no_log': True, 'type': 'list', 'elements': 'str'},
                'periodic-inform-interval': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'status': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'username': {'v_range': [['8.0.1', '']], 'type': 'str'}
            }
        }
    }

    module_option_spec = get_module_arg_spec('partial crud')
    module_arg_spec.update(module_option_spec)
    check_galaxy_version(module_arg_spec)
    module = AnsibleModule(argument_spec=check_parameter_bypass(module_arg_spec, 'system_cwmp'),
                           supports_check_mode=True)
    if not module._socket_path:
        module.fail_json(msg='MUST RUN IN HTTPAPI MODE')
    connection = Connection(module._socket_path)
    fmgd = NAPIManager('partial crud', module_arg_spec, urls_list,
                       None, 'data', module, connection)
    fmgd.process_partial_crud()
    module.exit_json(meta=module.params)


if __name__ == '__main__':
    main()
