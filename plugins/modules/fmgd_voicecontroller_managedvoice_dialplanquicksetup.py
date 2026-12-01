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
module: fmgd_voicecontroller_managedvoice_dialplanquicksetup
short_description: Simplified and brief dialplan for quick setup.
version_added: "1.3.0"
extends_documentation_fragment:
  - fortinet.fmgdevice.general
  - fortinet.fmgdevice.general.partial_crud
options:
  device:
    description: The parameter (device) in requested url.
    type: str
    required: true
  vdom:
    description: The parameter (vdom) in requested url.
    type: str
    required: true
  managed-voice:
    description: Deprecated, please use "managed_voice"
    type: str
  managed_voice:
    description: The parameter (managed-voice) in requested url.
    type: str
  voicecontroller_managedvoice_dialplanquicksetup:
    description: The top level parameters set.
    required: false
    type: dict
    suboptions:
      announcement:
        type: list
        elements: str
        description: Announcement sound file.
      auto_attendant:
        aliases: ['auto-attendant']
        type: list
        elements: str
        description: Auto attendant.
      emergency_call_trunk:
        aliases: ['emergency-call-trunk']
        type: list
        elements: str
        description: Trunk for emergency calls.
      incoming_call_action:
        aliases: ['incoming-call-action']
        type: str
        description: Call routing action.
        choices: ['go-voicemail', 'auto-attendant', 'play-announcement', 'dial-local-number']
      local_number:
        aliases: ['local-number']
        type: str
        description: Local number for extension or voicemail.
      outgoing_digits_pattern:
        aliases: ['outgoing-digits-pattern']
        type: list
        elements: str
        description: Outgoing digits pattern.
      status:
        type: str
        description: Enable/disable dialplan quick setup status.
        choices: ['disable', 'enable']
      trunk:
        type: list
        elements: str
        description: Participating trunks; empty means all trunks.
'''

EXAMPLES = '''
- name: Example playbook (generated based on argument schema)
  hosts: fortimanagers
  connection: httpapi
  gather_facts: false
  tasks:
    - name: Simplified and brief dialplan for quick setup.
      fortinet.fmgdevice.fmgd_voicecontroller_managedvoice_dialplanquicksetup:
        # workspace_locking_adom: <global or your adom name>
        device: <your own value>
        vdom: <your own value>
        managed_voice: <your own value>
        voicecontroller_managedvoice_dialplanquicksetup:
          # announcement: <list or string>
          # auto_attendant: <list or string>
          # emergency_call_trunk: <list or string>
          # incoming_call_action: <value in [go-voicemail, auto-attendant, play-announcement, ...]>
          # local_number: <string>
          # outgoing_digits_pattern: <list or string>
          # status: <value in [disable, enable]>
          # trunk: <list or string>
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
        '/pm/config/device/{device}/vdom/{vdom}/voice-controller/managed-voice/{managed-voice}/dialplan-quick-setup'
    ]
    module_arg_spec = {
        'device': {'required': True, 'type': 'str'},
        'vdom': {'required': True, 'type': 'str'},
        'managed-voice': {'type': 'str', 'api_name': 'managed_voice'},
        'managed_voice': {'type': 'str'},
        'voicecontroller_managedvoice_dialplanquicksetup': {
            'type': 'dict', 'v_range': [['8.0.1', '']],
            'options': {
                'announcement': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                'auto-attendant': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                'emergency-call-trunk': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                'incoming-call-action': {
                    'v_range': [['8.0.1', '']],
                    'choices': ['go-voicemail', 'auto-attendant', 'play-announcement', 'dial-local-number'],
                    'type': 'str'
                },
                'local-number': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'outgoing-digits-pattern': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                'status': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'trunk': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'}
            }
        }
    }

    module_option_spec = get_module_arg_spec('partial crud')
    module_arg_spec.update(module_option_spec)
    check_galaxy_version(module_arg_spec)
    module = AnsibleModule(argument_spec=check_parameter_bypass(module_arg_spec, 'voicecontroller_managedvoice_dialplanquicksetup'),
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
