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
module: fmgd_voicecontroller_managedvoice
short_description: Configure FortiVoice devices that are managed by this FortiGate.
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
  voicecontroller_managedvoice:
    description: The top level parameters set.
    required: false
    type: dict
    suboptions:
      auto_attendant:
        aliases: ['auto-attendant']
        type: list
        elements: dict
        description: Auto attendant.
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
                choices: ['call-queue', 'dial-extension', 'dial-operator', 'go-voicemail',
                          'hang-up', 'ring-group', 'start-over', 'auto-attendant',
                          'change-language', 'dial-number', 'lookup-name-directory', 'no-action',
                          'play-announcement']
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
      description:
        type: str
        description: Description.
      dialplan_quick_setup:
        aliases: ['dialplan-quick-setup']
        type: dict
        description: Dialplan quick setup.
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
      extension_ring_group:
        aliases: ['extension-ring-group']
        type: list
        elements: dict
        description: Extension ring group.
        suboptions:
          caller_id_option:
            aliases: ['caller-id-option']
            type: str
            description: Caller ID options.
            choices: ['replace', 'no-change', 'prefix', 'prefix-with-caller-id-from-ivr',
                      'replace-by-caller-id-from-ivr']
          display_name:
            aliases: ['display-name']
            type: str
            description: Ring group display name.
          external_numbers:
            aliases: ['external-numbers']
            type: str
            description: The member of external numbers in ring group.
          members:
            type: list
            elements: str
            description: The member of extension in ring group
          mode:
            type: str
            description: Mode of the ring.
            choices: ['ring-all', 'ring-sequential']
          name:
            type: str
            description: Extension ring group name.
          number:
            type: str
            description: Ring group extension number.
          status:
            type: str
            description: Enable/disable this extension.
            choices: ['disable', 'enable']
          timeout:
            type: int
            description: Maximum seconds to ring each extension.
      extension_user:
        aliases: ['extension-user']
        type: list
        elements: dict
        description: Extension user.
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
      fve_admin:
        aliases: ['fve-admin']
        type: str
        description: FortiVoice admin status; enable to authorize the FortiVoice as a managed voice.
        choices: ['disable', 'enable', 'discovered']
      fve_peer:
        aliases: ['fve-peer']
        type: list
        elements: str
        description: FortiVoice peer port.
      pbx_location:
        aliases: ['pbx-location']
        type: dict
        description: Pbx location.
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
      router_static:
        aliases: ['router-static']
        type: list
        elements: dict
        description: Router static.
        suboptions:
          comment:
            type: str
            description: Comment.
          dst:
            type: list
            elements: str
            description: Destination ip and mask for this route.
          gateway:
            type: str
            description: Gateway ip for this route.
          id:
            type: int
            description: Entry sequence number.
          interface:
            type: list
            elements: str
            description: Outgoing interface for this route.
          status:
            type: str
            description: Enable/disable route status.
            choices: ['disable', 'enable']
          voice_id:
            aliases: ['voice-id']
            type: str
            description: Voice id.
      sn:
        type: str
        description: Managed-voice serial number.
      sound_file:
        aliases: ['sound-file']
        type: list
        elements: dict
        description: Sound file.
        suboptions:
          name:
            type: str
            description: Voice Sound File.
      system_interface:
        aliases: ['system-interface']
        type: list
        elements: dict
        description: System interface.
        suboptions:
          allowaccess:
            type: list
            elements: str
            description: Permitted types of management access to this interface.
            choices: ['http', 'ssh', 'telnet', 'snmp', 'https', 'ping', 'ldap', 'mdns', 'ntp',
                      'sippnp', 'tftp']
          ip:
            type: list
            elements: str
            description: Interface IP address.
          mode:
            type: str
            description: Interface addressing mode.
            choices: ['static', 'dhcp']
          name:
            type: str
            description: FortiVoice system interface name.
          status:
            type: str
            description: Enable/disable system interface status.
            choices: ['disable', 'enable']
          webaccess:
            type: list
            elements: str
            description: Permitted types of web access to this interface.
            choices: ['admin', 'user-portal']
      trunk_sip_peer:
        aliases: ['trunk-sip-peer']
        type: list
        elements: dict
        description: Trunk sip peer.
        suboptions:
          caller_name:
            aliases: ['caller-name']
            type: str
            description: Outgoing caller name.
          caller_number:
            aliases: ['caller-number']
            type: str
            description: Outgoing caller number.
          max_channel:
            aliases: ['max-channel']
            type: int
            description: Max channel of the sip trunk.
          name:
            type: str
            description: FortiVoice trunk sip peer.
          password:
            type: list
            elements: str
            description: Authentication credentials.
          sip_port:
            aliases: ['sip-port']
            type: int
            description: SIP server port.
          sip_server:
            aliases: ['sip-server']
            type: str
            description: SIP server name/ip.
          status:
            type: str
            description: Enable/disable trunk sip peer status.
            choices: ['disable', 'enable']
          username:
            type: str
            description: Registration user name.
      voice_id:
        aliases: ['voice-id']
        type: str
        description: Managed-voice name.
      voice_profile:
        aliases: ['voice-profile']
        type: list
        elements: str
        description: FortiVoice profile.
'''

EXAMPLES = '''
- name: Example playbook (generated based on argument schema)
  hosts: fortimanagers
  connection: httpapi
  gather_facts: false
  tasks:
    - name: Configure FortiVoice devices that are managed by this FortiGate.
      fortinet.fmgdevice.fmgd_voicecontroller_managedvoice:
        # workspace_locking_adom: <global or your adom name>
        device: <your own value>
        vdom: <your own value>
        state: present # <value in [present, absent]>
        voicecontroller_managedvoice:
          # auto_attendant:
          #   - auto_attendant_name: <string>
          #     greeting: <list or string>
          #     greeting_mode: <value in [simple, scheduled]>
          #     invalid_input_action: <value in [dial-extension, dial-operator, go-voicemail, ...]>
          #     invalid_input_extension: <string>
          #     key_action:
          #       - action: <value in [call-queue, dial-extension, dial-operator, ...]>
          #         auto_attendant: <list or string>
          #         call_queue: <string>
          #         comments: <string>
          #         directory_category: <value in [system, business-group, department, ...]>
          #         extension: <string>
          #         external_number: <string>
          #         followed_action: <value in [hang-up, start-over, auto-attendant, ...]>
          #         name: <string>
          #         prompt_language: <list or string>
          #     max_invalid_input_allowed: <integer>
          #     max_start_over_times: <integer>
          #     name: <string>
          #     ring_duration: <integer>
          #     timeout: <integer>
          #     timeout_action: <value in [call-queue, dial-extension, dial-operator, ...]>
          #     timeout_call_queue: <string>
          #     timeout_extension: <string>
          # description: <string>
          # dialplan_quick_setup:
          #   announcement: <list or string>
          #   auto_attendant: <list or string>
          #   emergency_call_trunk: <list or string>
          #   incoming_call_action: <value in [go-voicemail, auto-attendant, play-announcement, ...]>
          #   local_number: <string>
          #   outgoing_digits_pattern: <list or string>
          #   status: <value in [disable, enable]>
          #   trunk: <list or string>
          # extension_ring_group:
          #   - caller_id_option: <value in [replace, no-change, prefix, ...]>
          #     display_name: <string>
          #     external_numbers: <string>
          #     members: <list or string>
          #     mode: <value in [ring-all, ring-sequential]>
          #     name: <string>
          #     number: <string>
          #     status: <value in [disable, enable]>
          #     timeout: <integer>
          # extension_user:
          #   - display_name: <string>
          #     mac_main: <string>
          #     name: <string>
          #     number: <string>
          #     sip_password: <list or string>
          #     softclient_license: <integer>
          #     softclient_status: <value in [disable, enable]>
          #     sound_language: <list or string>
          #     status: <value in [disable, enable]>
          # fve_admin: <value in [disable, enable, discovered]>
          # fve_peer: <list or string>
          # pbx_location:
          #   area_code: <list or string>
          #   contact_email: <string>
          #   contact_phone: <string>
          #   country: <string>
          #   default_timezone: <integer>
          #   emergency_email: <list or string>
          #   emergency_number: <list or string>
          #   main_display_name: <string>
          #   main_number: <string>
          #   pbx_address_city: <string>
          #   pbx_address_province: <string>
          #   pbx_address_street: <string>
          # router_static:
          #   - comment: <string>
          #     dst: <list or string>
          #     gateway: <string>
          #     id: <integer>
          #     interface: <list or string>
          #     status: <value in [disable, enable]>
          #     voice_id: <string>
          # sn: <string>
          # sound_file:
          #   - name: <string>
          # system_interface:
          #   - allowaccess: ["http", "ssh", "telnet", "snmp", "https", "ping", "ldap", "mdns",
          #                   "ntp", "sippnp", "tftp"]
          #     ip: <list or string>
          #     mode: <value in [static, dhcp]>
          #     name: <string>
          #     status: <value in [disable, enable]>
          #     webaccess: ["admin", "user-portal"]
          # trunk_sip_peer:
          #   - caller_name: <string>
          #     caller_number: <string>
          #     max_channel: <integer>
          #     name: <string>
          #     password: <list or string>
          #     sip_port: <integer>
          #     sip_server: <string>
          #     status: <value in [disable, enable]>
          #     username: <string>
          # voice_id: <string>
          # voice_profile: <list or string>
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
        '/pm/config/device/{device}/vdom/{vdom}/voice-controller/managed-voice'
    ]
    module_arg_spec = {
        'device': {'required': True, 'type': 'str'},
        'vdom': {'required': True, 'type': 'str'},
        'voicecontroller_managedvoice': {
            'type': 'dict', 'v_range': [['8.0.1', '']],
            'options': {
                'auto-attendant': {
                    'v_range': [['8.0.1', '']],
                    'type': 'list',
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
                                        'call-queue', 'dial-extension', 'dial-operator', 'go-voicemail', 'hang-up', 'ring-group', 'start-over',
                                        'auto-attendant', 'change-language', 'dial-number', 'lookup-name-directory', 'no-action', 'play-announcement'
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
                        'name': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'ring-duration': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'timeout': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'timeout-action': {
                            'v_range': [['8.0.1', '']],
                            'choices': ['call-queue', 'dial-extension', 'dial-operator', 'go-voicemail', 'hang-up', 'ring-group', 'start-over'],
                            'type': 'str'
                        },
                        'timeout-call-queue': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'timeout-extension': {'v_range': [['8.0.1', '']], 'type': 'str'}
                    },
                    'elements': 'dict'
                },
                'description': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'dialplan-quick-setup': {
                    'v_range': [['8.0.1', '']],
                    'type': 'dict',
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
                },
                'extension-ring-group': {
                    'v_range': [['8.0.1', '']],
                    'type': 'list',
                    'options': {
                        'caller-id-option': {
                            'v_range': [['8.0.1', '']],
                            'choices': ['replace', 'no-change', 'prefix', 'prefix-with-caller-id-from-ivr', 'replace-by-caller-id-from-ivr'],
                            'type': 'str'
                        },
                        'display-name': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'external-numbers': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'members': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                        'mode': {'v_range': [['8.0.1', '']], 'choices': ['ring-all', 'ring-sequential'], 'type': 'str'},
                        'name': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'number': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'status': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                        'timeout': {'v_range': [['8.0.1', '']], 'type': 'int'}
                    },
                    'elements': 'dict'
                },
                'extension-user': {
                    'v_range': [['8.0.1', '']],
                    'type': 'list',
                    'options': {
                        'display-name': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'mac-main': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'name': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'number': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'sip-password': {'v_range': [['8.0.1', '']], 'no_log': True, 'type': 'list', 'elements': 'str'},
                        'softclient-license': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'softclient-status': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                        'sound-language': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                        'status': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'}
                    },
                    'elements': 'dict'
                },
                'fve-admin': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable', 'discovered'], 'type': 'str'},
                'fve-peer': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                'pbx-location': {
                    'v_range': [['8.0.1', '']],
                    'type': 'dict',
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
                },
                'router-static': {
                    'v_range': [['8.0.1', '']],
                    'type': 'list',
                    'options': {
                        'comment': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'dst': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                        'gateway': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'id': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'interface': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                        'status': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                        'voice-id': {'v_range': [['8.0.1', '']], 'type': 'str'}
                    },
                    'elements': 'dict'
                },
                'sn': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'sound-file': {
                    'v_range': [['8.0.1', '']],
                    'type': 'list',
                    'options': {'name': {'v_range': [['8.0.1', '']], 'type': 'str'}},
                    'elements': 'dict'
                },
                'system-interface': {
                    'v_range': [['8.0.1', '']],
                    'type': 'list',
                    'options': {
                        'allowaccess': {
                            'v_range': [['8.0.1', '']],
                            'type': 'list',
                            'choices': ['http', 'ssh', 'telnet', 'snmp', 'https', 'ping', 'ldap', 'mdns', 'ntp', 'sippnp', 'tftp'],
                            'elements': 'str'
                        },
                        'ip': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'},
                        'mode': {'v_range': [['8.0.1', '']], 'choices': ['static', 'dhcp'], 'type': 'str'},
                        'name': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'status': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                        'webaccess': {'v_range': [['8.0.1', '']], 'type': 'list', 'choices': ['admin', 'user-portal'], 'elements': 'str'}
                    },
                    'elements': 'dict'
                },
                'trunk-sip-peer': {
                    'v_range': [['8.0.1', '']],
                    'type': 'list',
                    'options': {
                        'caller-name': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'caller-number': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'max-channel': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'name': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'password': {'v_range': [['8.0.1', '']], 'no_log': True, 'type': 'list', 'elements': 'str'},
                        'sip-port': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'sip-server': {'v_range': [['8.0.1', '']], 'type': 'str'},
                        'status': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                        'username': {'v_range': [['8.0.1', '']], 'type': 'str'}
                    },
                    'elements': 'dict'
                },
                'voice-id': {'v_range': [['8.0.1', '']], 'type': 'str'},
                'voice-profile': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'}
            }
        }
    }

    module_option_spec = get_module_arg_spec('full crud')
    module_arg_spec.update(module_option_spec)
    check_galaxy_version(module_arg_spec)
    module = AnsibleModule(argument_spec=check_parameter_bypass(module_arg_spec, 'voicecontroller_managedvoice'),
                           supports_check_mode=True)
    if not module._socket_path:
        module.fail_json(msg='MUST RUN IN HTTPAPI MODE')
    connection = Connection(module._socket_path)
    fmgd = NAPIManager('full crud', module_arg_spec, urls_list,
                       None, 'data', module, connection)
    fmgd.process_crud()
    module.exit_json(meta=module.params)


if __name__ == '__main__':
    main()
