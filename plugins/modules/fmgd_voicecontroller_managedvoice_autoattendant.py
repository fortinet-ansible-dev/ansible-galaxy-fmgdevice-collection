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
module: fmgd_voicecontroller_managedvoice_autoattendant
short_description: Configure auto attendant service.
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
  managed-voice:
    description: Deprecated, please use "managed_voice"
    type: str
  managed_voice:
    description: The parameter (managed-voice) in requested url.
    type: str
  voicecontroller_managedvoice_autoattendant:
    description: The top level parameters set.
    required: false
    type: dict
    suboptions:
      auto_attendant_name:
        aliases: ['auto-attendant-name']
        type: str
        description: Auto attendant description.
      greeting:
        type: list
        elements: str
        description: Greeting sound filename.
      greeting_mode:
        aliases: ['greeting-mode']
        type: str
        description: Greeting mode.
        choices: ['simple', 'scheduled']
      invalid_input_action:
        aliases: ['invalid-input-action']
        type: str
        description: Action after number of invalid input exceed limit.
        choices: ['dial-extension', 'dial-operator', 'go-voicemail', 'hang-up', 'ring-group']
      invalid_input_extension:
        aliases: ['invalid-input-extension']
        type: str
        description: Extension number when number of invalid input exceeds limit.
      key_action:
        aliases: ['key-action']
        type: list
        elements: dict
        description: Key action.
        suboptions:
          action:
            type: str
            description: Key action type.
            choices: ['call-queue', 'dial-extension', 'dial-operator', 'go-voicemail', 'hang-up',
                      'ring-group', 'start-over', 'auto-attendant', 'change-language',
                      'dial-number', 'lookup-name-directory', 'no-action', 'play-announcement']
          auto_attendant:
            aliases: ['auto-attendant']
            type: list
            elements: str
            description: Auto attendant profile.
          call_queue:
            aliases: ['call-queue']
            type: str
            description: Call queue used in call process.
          comments:
            type: str
            description: Comments for this key action.
          directory_category:
            aliases: ['directory-category']
            type: str
            description: Directory category for soft client
            choices: ['system', 'business-group', 'department', 'survivability-branch']
          extension:
            type: str
            description: Extension number or user id.
          external_number:
            aliases: ['external-number']
            type: str
            description: Dial external number.
          followed_action:
            aliases: ['followed-action']
            type: str
            description: Follow action type
            choices: ['hang-up', 'start-over', 'auto-attendant', 'no-action']
          name:
            type: str
            description: Key action ID.
          prompt_language:
            aliases: ['prompt-language']
            type: list
            elements: str
            description: Choose the new prompt language.
      max_invalid_input_allowed:
        aliases: ['max-invalid-input-allowed']
        type: int
        description: Maximum number of invalid input allowed.
      max_start_over_times:
        aliases: ['max-start-over-times']
        type: int
        description: Maximum start over times.
      name:
        type: str
        description: Auto Attendant service name.
        required: true
      ring_duration:
        aliases: ['ring-duration']
        type: int
        description: Ring duration before answer.
      timeout:
        type: int
        description: Maximum seconds to wait.
      timeout_action:
        aliases: ['timeout-action']
        type: str
        description: Timeout action type.
        choices: ['call-queue', 'dial-extension', 'dial-operator', 'go-voicemail', 'hang-up',
                  'ring-group', 'start-over']
      timeout_call_queue:
        aliases: ['timeout-call-queue']
        type: str
        description: Call queue to dial upon timeout.
      timeout_extension:
        aliases: ['timeout-extension']
        type: str
        description: Extension number to dial upon timeout.
'''

EXAMPLES = '''
- name: Example playbook (generated based on argument schema)
  hosts: fortimanagers
  connection: httpapi
  gather_facts: false
  tasks:
    - name: Configure auto attendant service.
      fortinet.fmgdevice.fmgd_voicecontroller_managedvoice_autoattendant:
        # workspace_locking_adom: <global or your adom name>
        device: <your own value>
        vdom: <your own value>
        managed_voice: <your own value>
        state: present # <value in [present, absent]>
        voicecontroller_managedvoice_autoattendant:
          name: "your value" # Required variable, string
          # auto_attendant_name: <string>
          # greeting: <list or string>
          # greeting_mode: <value in [simple, scheduled]>
          # invalid_input_action: <value in [dial-extension, dial-operator, go-voicemail, ...]>
          # invalid_input_extension: <string>
          # key_action:
          #   - action: <value in [call-queue, dial-extension, dial-operator, ...]>
          #     auto_attendant: <list or string>
          #     call_queue: <string>
          #     comments: <string>
          #     directory_category: <value in [system, business-group, department, ...]>
          #     extension: <string>
          #     external_number: <string>
          #     followed_action: <value in [hang-up, start-over, auto-attendant, ...]>
          #     name: <string>
          #     prompt_language: <list or string>
          # max_invalid_input_allowed: <integer>
          # max_start_over_times: <integer>
          # ring_duration: <integer>
          # timeout: <integer>
          # timeout_action: <value in [call-queue, dial-extension, dial-operator, ...]>
          # timeout_call_queue: <string>
          # timeout_extension: <string>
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
        '/pm/config/device/{device}/vdom/{vdom}/voice-controller/managed-voice/{managed-voice}/auto-attendant'
    ]
    module_arg_spec = {
        'device': {'required': True, 'type': 'str'},
        'vdom': {'required': True, 'type': 'str'},
        'managed-voice': {'type': 'str', 'api_name': 'managed_voice'},
        'managed_voice': {'type': 'str'},
        'voicecontroller_managedvoice_autoattendant': {
            'type': 'dict', 'v_range': [['8.0.1', '']],
            'options': {
                'auto-attendant-name': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'greeting': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                'greeting-mode': {'v_range': [['8.0.1', '']], 'choices': ['simple', 'scheduled'], 'type': 'str'},
                'invalid-input-action': {
                    'v_range': [['8.0.1', '']],
                    'choices': ['dial-extension', 'dial-operator', 'go-voicemail', 'hang-up', 'ring-group'],
                    'type': 'str'
                },
                'invalid-input-extension': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'key-action': {
                    'v_range': [['8.0.1', '']],
                    'no_log': False,
                    'type': 'list',
                    'options': {
                        'action': {
                            'v_range': [['8.0.1', '']],
                            'choices': [
                                'call-queue', 'dial-extension', 'dial-operator', 'go-voicemail', 'hang-up', 'ring-group', 'start-over', 'auto-attendant',
                                'change-language', 'dial-number', 'lookup-name-directory', 'no-action', 'play-announcement'
                            ],
                            'type': 'str'
                        },
                        'auto-attendant': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                        'call-queue': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'comments': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'directory-category': {
                            'v_range': [['8.0.1', '']],
                            'choices': ['system', 'business-group', 'department', 'survivability-branch'],
                            'type': 'str'
                        },
                        'extension': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'external-number': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'followed-action': {
                            'v_range': [['8.0.1', '']],
                            'choices': ['hang-up', 'start-over', 'auto-attendant', 'no-action'],
                            'type': 'str'
                        },
                        'name': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'prompt-language': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'}
                    },
                    'elements': 'dict'
                },
                'max-invalid-input-allowed': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'max-start-over-times': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'name': {'v_range': [['8.0.1', '']], 'required': True, 'type': 'str'},
                'ring-duration': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'timeout': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'timeout-action': {
                    'v_range': [['8.0.1', '']],
                    'choices': ['call-queue', 'dial-extension', 'dial-operator', 'go-voicemail', 'hang-up', 'ring-group', 'start-over'],
                    'type': 'str'
                },
                'timeout-call-queue': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'timeout-extension': {'v_range': [['8.0.1', '']], 'type': 'str'}
            }
        }
    }

    module_option_spec = get_module_arg_spec('full crud')
    module_arg_spec.update(module_option_spec)
    check_galaxy_version(module_arg_spec)
    module = AnsibleModule(argument_spec=check_parameter_bypass(module_arg_spec, 'voicecontroller_managedvoice_autoattendant'),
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
