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
module: fmgd_voicecontroller_managedvoice_pbxlocation
short_description: Configure location of PBX.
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
  voicecontroller_managedvoice_pbxlocation:
    description: The top level parameters set.
    required: false
    type: dict
    suboptions:
      area_code:
        aliases: ['area-code']
        type: list
        elements: str
        description: Area codes.
      contact_email:
        aliases: ['contact-email']
        type: str
        description: Contact Email.
      contact_phone:
        aliases: ['contact-phone']
        type: str
        description: Contact Phone.
      country:
        type: str
        description: Country of this PBX.
      default_timezone:
        aliases: ['default-timezone']
        type: int
        description: Default timezone.
      emergency_email:
        aliases: ['emergency-email']
        type: list
        elements: str
        description: Numbers of emergency.
      emergency_number:
        aliases: ['emergency-number']
        type: list
        elements: str
        description: Numbers of emergency.
      main_display_name:
        aliases: ['main-display-name']
        type: str
        description: Main display name.
      main_number:
        aliases: ['main-number']
        type: str
        description: Main number.
      pbx_address_city:
        aliases: ['pbx-address-city']
        type: str
        description: Address city.
      pbx_address_province:
        aliases: ['pbx-address-province']
        type: str
        description: Address province.
      pbx_address_street:
        aliases: ['pbx-address-street']
        type: str
        description: Address street.
'''

EXAMPLES = '''
- name: Example playbook (generated based on argument schema)
  hosts: fortimanagers
  connection: httpapi
  gather_facts: false
  tasks:
    - name: Configure location of PBX.
      fortinet.fmgdevice.fmgd_voicecontroller_managedvoice_pbxlocation:
        # workspace_locking_adom: <global or your adom name>
        device: <your own value>
        vdom: <your own value>
        managed_voice: <your own value>
        voicecontroller_managedvoice_pbxlocation:
          # area_code: <list or string>
          # contact_email: <string>
          # contact_phone: <string>
          # country: <string>
          # default_timezone: <integer>
          # emergency_email: <list or string>
          # emergency_number: <list or string>
          # main_display_name: <string>
          # main_number: <string>
          # pbx_address_city: <string>
          # pbx_address_province: <string>
          # pbx_address_street: <string>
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
        '/pm/config/device/{device}/vdom/{vdom}/voice-controller/managed-voice/{managed-voice}/pbx-location'
    ]
    module_arg_spec = {
        'device': {'required': True, 'type': 'str'},
        'vdom': {'required': True, 'type': 'str'},
        'managed-voice': {'type': 'str', 'api_name': 'managed_voice'},
        'managed_voice': {'type': 'str'},
        'voicecontroller_managedvoice_pbxlocation': {
            'type': 'dict', 'v_range': [['8.0.1', '']],
            'options': {
                'area-code': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                'contact-email': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'contact-phone': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'country': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'default-timezone': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'emergency-email': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                'emergency-number': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                'main-display-name': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'main-number': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'pbx-address-city': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'pbx-address-province': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'pbx-address-street': {'v_range': [['8.0.1', '']], 'type': 'str'}
            }
        }
    }

    module_option_spec = get_module_arg_spec('partial crud')
    module_arg_spec.update(module_option_spec)
    check_galaxy_version(module_arg_spec)
    module = AnsibleModule(argument_spec=check_parameter_bypass(module_arg_spec, 'voicecontroller_managedvoice_pbxlocation'),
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
