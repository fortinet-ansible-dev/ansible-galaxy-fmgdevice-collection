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
module: fmgd_system_devicestatusmonitor
short_description: Configure Device Status Monitor Profile.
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
  system_devicestatusmonitor:
    description: The top level parameters set.
    required: false
    type: dict
    suboptions:
      comment:
        type: str
        description: Comment.
      filters:
        type: list
        elements: dict
        description: Filters.
        suboptions:
          id:
            type: int
            description: ID.
          negate:
            type: str
            description: Inverse filter value.
            choices: ['disable', 'enable']
          type:
            type: str
            description: Device filter type.
            choices: ['hardware-vendor', 'hardware-version', 'hardware-type', 'os-name',
                      'os-version']
          value:
            type: str
            description: Filter value.
      match_logic:
        aliases: ['match-logic']
        type: str
        description: Filter matching logic.
        choices: ['or', 'and']
      monitor_maclist:
        aliases: ['monitor-maclist']
        type: list
        elements: str
        description: Monitor device list.
      name:
        type: str
        description: Name.
        required: true
      offline_tolerance:
        aliases: ['offline-tolerance']
        type: int
        description: Maximum time, in percentage of online-duration that a monitored device is allowed to be offline while still being considered online
      online_duration:
        aliases: ['online-duration']
        type: int
        description: Configure the continuous online duration required for a monitored device to trigger a system log in seconds
      status:
        type: str
        description: Enable/disable the monitor profile.
        choices: ['disable', 'enable']
'''

EXAMPLES = '''
- name: Example playbook (generated based on argument schema)
  hosts: fortimanagers
  connection: httpapi
  gather_facts: false
  tasks:
    - name: Configure Device Status Monitor Profile.
      fortinet.fmgdevice.fmgd_system_devicestatusmonitor:
        # workspace_locking_adom: <global or your adom name>
        device: <your own value>
        vdom: <your own value>
        state: present # <value in [present, absent]>
        system_devicestatusmonitor:
          name: "your value" # Required variable, string
          # comment: <string>
          # filters:
          #   - id: <integer>
          #     negate: <value in [disable, enable]>
          #     type: <value in [hardware-vendor, hardware-version, hardware-type, ...]>
          #     value: <string>
          # match_logic: <value in [or, and]>
          # monitor_maclist: <list or string>
          # offline_tolerance: <integer>
          # online_duration: <integer>
          # status: <value in [disable, enable]>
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
        '/pm/config/device/{device}/vdom/{vdom}/system/device-status-monitor'
    ]
    module_arg_spec = {
        'device': {'required': True, 'type': 'str'},
        'vdom': {'required': True, 'type': 'str'},
        'system_devicestatusmonitor': {
            'type': 'dict', 'v_range': [['8.0.1', '']],
            'options': {
                'comment': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'filters': {
                    'v_range': [['8.0.1', '']],
                    'type': 'list',
                    'options': {
                        'id': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'negate': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                        'type': {
                            'v_range': [['8.0.1', '']],
                            'choices': ['hardware-vendor', 'hardware-version', 'hardware-type', 'os-name', 'os-version'],
                            'type': 'str'
                        },
                        'value': {'v_range': [['8.0.1', '']], 'type': 'str'}
                    },
                    'elements': 'dict'
                },
                'match-logic': {'v_range': [['8.0.1', '']], 'choices': ['or', 'and'], 'type': 'str'},
                'monitor-maclist': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                'name': {'v_range': [['8.0.1', '']], 'required': True, 'type': 'str'},
                'offline-tolerance': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'online-duration': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'status': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'}
            }
        }
    }

    module_option_spec = get_module_arg_spec('full crud')
    module_arg_spec.update(module_option_spec)
    check_galaxy_version(module_arg_spec)
    module = AnsibleModule(argument_spec=check_parameter_bypass(module_arg_spec, 'system_devicestatusmonitor'),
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
