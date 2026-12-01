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
module: fmgd_voicecontroller_managedvoice_extensionuser
short_description: Configure extension users.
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
  voicecontroller_managedvoice_extensionuser:
    description: The top level parameters set.
    required: false
    type: dict
    suboptions:
      display_name:
        aliases: ['display-name']
        type: str
        description: User display name.
      mac_main:
        aliases: ['mac-main']
        type: str
        description: Main SIP phone MAC.
      name:
        type: str
        description: Extension user name.
        required: true
      number:
        type: str
        description: User extension number.
      sip_password:
        aliases: ['sip-password']
        type: list
        elements: str
        description: SIP password.
      softclient_license:
        aliases: ['softclient-license']
        type: int
        description: Number of licensed softclient
      softclient_status:
        aliases: ['softclient-status']
        type: str
        description: Enable/disable extension user softclient status.
        choices: ['disable', 'enable']
      sound_language:
        aliases: ['sound-language']
        type: list
        elements: str
        description: Prompt sound language.
      status:
        type: str
        description: Enable/disable extension user status.
        choices: ['disable', 'enable']
'''

EXAMPLES = '''
- name: Example playbook (generated based on argument schema)
  hosts: fortimanagers
  connection: httpapi
  gather_facts: false
  tasks:
    - name: Configure extension users.
      fortinet.fmgdevice.fmgd_voicecontroller_managedvoice_extensionuser:
        # workspace_locking_adom: <global or your adom name>
        device: <your own value>
        vdom: <your own value>
        managed_voice: <your own value>
        state: present # <value in [present, absent]>
        voicecontroller_managedvoice_extensionuser:
          name: "your value" # Required variable, string
          # display_name: <string>
          # mac_main: <string>
          # number: <string>
          # sip_password: <list or string>
          # softclient_license: <integer>
          # softclient_status: <value in [disable, enable]>
          # sound_language: <list or string>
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
        '/pm/config/device/{device}/vdom/{vdom}/voice-controller/managed-voice/{managed-voice}/extension-user'
    ]
    module_arg_spec = {
        'device': {'required': True, 'type': 'str'},
        'vdom': {'required': True, 'type': 'str'},
        'managed-voice': {'type': 'str', 'api_name': 'managed_voice'},
        'managed_voice': {'type': 'str'},
        'voicecontroller_managedvoice_extensionuser': {
            'type': 'dict', 'v_range': [['8.0.1', '']],
            'options': {
                'display-name': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'mac-main': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'name': {'v_range': [['8.0.1', '']], 'required': True, 'type': 'str'},
                'number': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'sip-password': {'v_range': [['8.0.1', '']], 'no_log': True, 'type': 'list', 'elements': 'str'},
                'softclient-license': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'softclient-status': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'sound-language': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                'status': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'}
            }
        }
    }

    module_option_spec = get_module_arg_spec('full crud')
    module_arg_spec.update(module_option_spec)
    check_galaxy_version(module_arg_spec)
    module = AnsibleModule(argument_spec=check_parameter_bypass(module_arg_spec, 'voicecontroller_managedvoice_extensionuser'),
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
