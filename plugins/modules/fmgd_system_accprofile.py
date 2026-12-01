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
module: fmgd_system_accprofile
short_description: Configure access profiles for system administrators.
version_added: "1.0.0"
extends_documentation_fragment:
  - fortinet.fmgdevice.general
  - fortinet.fmgdevice.general.full_crud
options:
  device:
    description: The parameter (device) in requested url.
    type: str
    required: true
  system_accprofile:
    description: The top level parameters set.
    required: false
    type: dict
    suboptions:
      admintimeout:
        type: int
        description: Administrator timeout for this access profile
      admintimeout_override:
        aliases: ['admintimeout-override']
        type: str
        description: Enable/disable overriding the global administrator idle timeout.
        choices: ['disable', 'enable']
      authgrp:
        type: str
        description: Administrator access to Users and Devices.
        choices: ['none', 'read', 'read-write']
      cli_config:
        aliases: ['cli-config']
        type: str
        description: Enable/disable permission to run config commands.
        choices: ['disable', 'enable']
      cli_diagnose:
        aliases: ['cli-diagnose']
        type: str
        description: Enable/disable permission to run diagnostic commands.
        choices: ['disable', 'enable']
      cli_exec:
        aliases: ['cli-exec']
        type: str
        description: Enable/disable permission to run execute commands.
        choices: ['disable', 'enable']
      cli_get:
        aliases: ['cli-get']
        type: str
        description: Enable/disable permission to run get commands.
        choices: ['disable', 'enable']
      cli_show:
        aliases: ['cli-show']
        type: str
        description: Enable/disable permission to run show commands.
        choices: ['disable', 'enable']
      comments:
        type: str
        description: Comment.
      ftviewgrp:
        type: str
        description: FortiView.
        choices: ['none', 'read', 'read-write']
      fwgrp:
        type: str
        description: Administrator access to the Firewall configuration.
        choices: ['none', 'read', 'read-write', 'custom']
      fwgrp_permission:
        aliases: ['fwgrp-permission']
        type: dict
        description: Fwgrp permission.
        suboptions:
          address:
            type: str
            description: Address Configuration.
            choices: ['none', 'read', 'read-write']
          others:
            type: str
            description: Other Firewall Configuration.
            choices: ['none', 'read', 'read-write']
          policy:
            type: str
            description: Policy Configuration.
            choices: ['none', 'read', 'read-write']
          schedule:
            type: str
            description: Schedule Configuration.
            choices: ['none', 'read', 'read-write']
          service:
            type: str
            description: Service Configuration.
            choices: ['none', 'read', 'read-write']
          packet_capture:
            aliases: ['packet-capture']
            type: str
            description: Packet Capture configuration.
            choices: ['none', 'read', 'read-write']
      loggrp:
        type: str
        description: Administrator access to Logging and Reporting including viewing log messages.
        choices: ['none', 'read', 'read-write', 'custom']
      loggrp_permission:
        aliases: ['loggrp-permission']
        type: dict
        description: Loggrp permission.
        suboptions:
          config:
            type: str
            description: Log & Report configuration.
            choices: ['none', 'read', 'read-write']
          data_access:
            aliases: ['data-access']
            type: str
            description: Log & Report Data Access.
            choices: ['none', 'read', 'read-write']
          report_access:
            aliases: ['report-access']
            type: str
            description: Log & Report Report Access.
            choices: ['none', 'read', 'read-write']
          threat_weight:
            aliases: ['threat-weight']
            type: str
            description: Log & Report Threat Weight.
            choices: ['none', 'read', 'read-write']
      name:
        type: str
        description: Profile name.
        required: true
      netgrp:
        type: str
        description: Network Configuration.
        choices: ['none', 'read', 'read-write', 'custom']
      netgrp_permission:
        aliases: ['netgrp-permission']
        type: dict
        description: Netgrp permission.
        suboptions:
          cfg:
            type: str
            description: Network Configuration.
            choices: ['none', 'read', 'read-write']
          packet_capture:
            aliases: ['packet-capture']
            type: str
            description: Packet Capture Configuration.
            choices: ['none', 'read', 'read-write']
          route_cfg:
            aliases: ['route-cfg']
            type: str
            description: Router Configuration.
            choices: ['none', 'read', 'read-write']
      scope:
        type: str
        description: Scope of admin access
        choices: ['vdom', 'global']
      secfabgrp:
        type: str
        description: Security Fabric.
        choices: ['none', 'read', 'read-write', 'custom']
      sysgrp:
        type: str
        description: System Configuration.
        choices: ['none', 'read', 'read-write', 'custom']
      sysgrp_permission:
        aliases: ['sysgrp-permission']
        type: dict
        description: Sysgrp permission.
        suboptions:
          admin:
            type: str
            description: Administrator Users.
            choices: ['none', 'read', 'read-write']
          cfg:
            type: str
            description: System Configuration.
            choices: ['none', 'read', 'read-write']
          mnt:
            type: str
            description: Maintenance.
            choices: ['none', 'read', 'read-write']
          upd:
            type: str
            description: FortiGuard Updates.
            choices: ['none', 'read', 'read-write']
      system_diagnostics:
        aliases: ['system-diagnostics']
        type: str
        description: Enable/disable permission to run system diagnostic commands.
        choices: ['disable', 'enable']
      system_execute_ssh:
        aliases: ['system-execute-ssh']
        type: str
        description: Enable/disable permission to execute SSH commands.
        choices: ['disable', 'enable']
      system_execute_telnet:
        aliases: ['system-execute-telnet']
        type: str
        description: Enable/disable permission to execute TELNET commands.
        choices: ['disable', 'enable']
      utmgrp:
        type: str
        description: Administrator access to Security Profiles.
        choices: ['none', 'read', 'read-write', 'custom']
      utmgrp_permission:
        aliases: ['utmgrp-permission']
        type: dict
        description: Utmgrp permission.
        suboptions:
          antivirus:
            type: str
            description: Antivirus profiles and settings.
            choices: ['none', 'read', 'read-write']
          application_control:
            aliases: ['application-control']
            type: str
            description: Application Control profiles and settings.
            choices: ['none', 'read', 'read-write']
          casb:
            type: str
            description: Inline CASB filter profile and settings
            choices: ['none', 'read', 'read-write']
          data_leak_prevention:
            aliases: ['data-leak-prevention']
            type: str
            description: DLP profiles and settings.
            choices: ['none', 'read', 'read-write']
          dlp:
            type: str
            description: DLP profiles and settings.
            choices: ['none', 'read', 'read-write']
          dnsfilter:
            type: str
            description: DNS Filter profiles and settings.
            choices: ['none', 'read', 'read-write']
          emailfilter:
            type: str
            description: Email Filter and settings.
            choices: ['none', 'read', 'read-write']
          endpoint_control:
            aliases: ['endpoint-control']
            type: str
            description: FortiClient Profiles.
            choices: ['none', 'read', 'read-write']
          file_filter:
            aliases: ['file-filter']
            type: str
            description: File-filter profiles and settings.
            choices: ['none', 'read', 'read-write']
          icap:
            type: str
            description: ICAP profiles and settings.
            choices: ['none', 'read', 'read-write']
          ips:
            type: str
            description: IPS profiles and settings.
            choices: ['none', 'read', 'read-write']
          mmsgtp:
            type: str
            description: UTM permission.
            choices: ['none', 'read', 'read-write']
          videofilter:
            type: str
            description: Video filter profiles and settings.
            choices: ['none', 'read', 'read-write']
          virtual_patch:
            aliases: ['virtual-patch']
            type: str
            description: Virtual patch profiles and settings.
            choices: ['none', 'read', 'read-write']
          voip:
            type: str
            description: VoIP profiles and settings.
            choices: ['none', 'read', 'read-write']
          waf:
            type: str
            description: Web Application Firewall profiles and settings.
            choices: ['none', 'read', 'read-write']
          webfilter:
            type: str
            description: Web Filter profiles and settings.
            choices: ['none', 'read', 'read-write']
          data_loss_prevention:
            aliases: ['data-loss-prevention']
            type: str
            description: DLP profiles and settings.
            choices: ['none', 'read', 'read-write']
          spamfilter:
            type: str
            description: AntiSpam filter and settings.
            choices: ['none', 'read', 'read-write']
          telemetry:
            type: str
            description: Telemetry profile and settings.
            choices: ['none', 'read', 'read-write']
      vpngrp:
        type: str
        description: Administrator access to IPsec, SSL, PPTP, and L2TP VPN.
        choices: ['none', 'read', 'read-write']
      wanoptgrp:
        type: str
        description: Administrator access to WAN Opt & Cache.
        choices: ['none', 'read', 'read-write']
      wifi:
        type: str
        description: Administrator access to the WiFi controller and Switch controller.
        choices: ['none', 'read', 'read-write']
      admingrp:
        type: str
        description: Administrator access to add, remove, and edit admin accounts and access profiles.
        choices: ['none', 'read', 'read-write']
      certgrp:
        type: str
        description: Administrator access to the Certificate Configuration.
        choices: ['none', 'read', 'read-write']
      routegrp:
        type: str
        description: Administrator access to the Routing configuration.
        choices: ['none', 'read', 'read-write']
      mntgrp:
        type: str
        description: Administrator access to maintenance commands including reset to factory defaults, format log disk, reboot, restore, and shutdown.
        choices: ['none', 'read', 'read-write']
      updategrp:
        type: str
        description: Administrator access to the FortiGuard configuration and requesting FortiGuard updates.
        choices: ['none', 'read', 'read-write']
      secfabgrp_permission:
        aliases: ['secfabgrp-permission']
        type: dict
        description: Secfabgrp permission.
        suboptions:
          csffoo:
            type: str
            description: Fabric Overlay Orchestrator profiles and settings.
            choices: ['none', 'read', 'read-write']
          csfsys:
            type: str
            description: Security Fabric system profiles and settings.
            choices: ['none', 'read', 'read-write']
          mmsgtp:
            type: str
            description: UTM permission.
            choices: ['none', 'read', 'read-write']
      gui_ai_assistant:
        aliases: ['gui-ai-assistant']
        type: str
        description: Enable/disable permission to use AI assistant.
        choices: ['disable', 'enable']
      gui_custom_theme:
        aliases: ['gui-custom-theme']
        type: list
        elements: str
        description: Custom theme that overrides the default FortiGate theme.
      gui_theme:
        aliases: ['gui-theme']
        type: str
        description: Predefined theme that overrides the default FortiGate theme.
        choices: ['melongene', 'mariner', 'neutrino', 'jade', 'graphite', 'dark-matter', 'onyx',
                  'eclipse', 'retro', 'jet-stream', 'security-fabric', 'none']
      gui_theme_type:
        aliases: ['gui-theme-type']
        type: str
        description: Use predefined themes or custom themes.
        choices: ['predefined', 'custom']
      gui_custom_table_menu_style:
        aliases: ['gui-custom-table-menu-style']
        type: str
        description: Table menu style that overrides the global setting for this admin.
        choices: ['inline', 'bottom', 'top']
      gui_table_menu_style_type:
        aliases: ['gui-table-menu-style-type']
        type: str
        description: Use the global table menu style or a custom table menu style.
        choices: ['custom', 'inherit']
'''

EXAMPLES = '''
- name: Example playbook (generated based on argument schema)
  hosts: fortimanagers
  connection: httpapi
  gather_facts: false
  tasks:
    - name: Configure access profiles for system administrators.
      fortinet.fmgdevice.fmgd_system_accprofile:
        # workspace_locking_adom: <global or your adom name>
        device: <your own value>
        state: present # <value in [present, absent]>
        system_accprofile:
          name: "your value" # Required variable, string
          # admintimeout: <integer>
          # admintimeout_override: <value in [disable, enable]>
          # authgrp: <value in [none, read, read-write]>
          # cli_config: <value in [disable, enable]>
          # cli_diagnose: <value in [disable, enable]>
          # cli_exec: <value in [disable, enable]>
          # cli_get: <value in [disable, enable]>
          # cli_show: <value in [disable, enable]>
          # comments: <string>
          # ftviewgrp: <value in [none, read, read-write]>
          # fwgrp: <value in [none, read, read-write, ...]>
          # fwgrp_permission:
          #   address: <value in [none, read, read-write]>
          #   others: <value in [none, read, read-write]>
          #   policy: <value in [none, read, read-write]>
          #   schedule: <value in [none, read, read-write]>
          #   service: <value in [none, read, read-write]>
          #   packet_capture: <value in [none, read, read-write]>
          # loggrp: <value in [none, read, read-write, ...]>
          # loggrp_permission:
          #   config: <value in [none, read, read-write]>
          #   data_access: <value in [none, read, read-write]>
          #   report_access: <value in [none, read, read-write]>
          #   threat_weight: <value in [none, read, read-write]>
          # netgrp: <value in [none, read, read-write, ...]>
          # netgrp_permission:
          #   cfg: <value in [none, read, read-write]>
          #   packet_capture: <value in [none, read, read-write]>
          #   route_cfg: <value in [none, read, read-write]>
          # scope: <value in [vdom, global]>
          # secfabgrp: <value in [none, read, read-write, ...]>
          # sysgrp: <value in [none, read, read-write, ...]>
          # sysgrp_permission:
          #   admin: <value in [none, read, read-write]>
          #   cfg: <value in [none, read, read-write]>
          #   mnt: <value in [none, read, read-write]>
          #   upd: <value in [none, read, read-write]>
          # system_diagnostics: <value in [disable, enable]>
          # system_execute_ssh: <value in [disable, enable]>
          # system_execute_telnet: <value in [disable, enable]>
          # utmgrp: <value in [none, read, read-write, ...]>
          # utmgrp_permission:
          #   antivirus: <value in [none, read, read-write]>
          #   application_control: <value in [none, read, read-write]>
          #   casb: <value in [none, read, read-write]>
          #   data_leak_prevention: <value in [none, read, read-write]>
          #   dlp: <value in [none, read, read-write]>
          #   dnsfilter: <value in [none, read, read-write]>
          #   emailfilter: <value in [none, read, read-write]>
          #   endpoint_control: <value in [none, read, read-write]>
          #   file_filter: <value in [none, read, read-write]>
          #   icap: <value in [none, read, read-write]>
          #   ips: <value in [none, read, read-write]>
          #   mmsgtp: <value in [none, read, read-write]>
          #   videofilter: <value in [none, read, read-write]>
          #   virtual_patch: <value in [none, read, read-write]>
          #   voip: <value in [none, read, read-write]>
          #   waf: <value in [none, read, read-write]>
          #   webfilter: <value in [none, read, read-write]>
          #   data_loss_prevention: <value in [none, read, read-write]>
          #   spamfilter: <value in [none, read, read-write]>
          #   telemetry: <value in [none, read, read-write]>
          # vpngrp: <value in [none, read, read-write]>
          # wanoptgrp: <value in [none, read, read-write]>
          # wifi: <value in [none, read, read-write]>
          # admingrp: <value in [none, read, read-write]>
          # certgrp: <value in [none, read, read-write]>
          # routegrp: <value in [none, read, read-write]>
          # mntgrp: <value in [none, read, read-write]>
          # updategrp: <value in [none, read, read-write]>
          # secfabgrp_permission:
          #   csffoo: <value in [none, read, read-write]>
          #   csfsys: <value in [none, read, read-write]>
          #   mmsgtp: <value in [none, read, read-write]>
          # gui_ai_assistant: <value in [disable, enable]>
          # gui_custom_theme: <list or string>
          # gui_theme: <value in [melongene, mariner, neutrino, ...]>
          # gui_theme_type: <value in [predefined, custom]>
          # gui_custom_table_menu_style: <value in [inline, bottom, top]>
          # gui_table_menu_style_type: <value in [custom, inherit]>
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
        '/pm/config/device/{device}/global/system/accprofile'
    ]
    module_arg_spec = {
        'device': {'required': True, 'type': 'str'},
        'system_accprofile': {
            'type': 'dict', 'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']],
            'options': {
                'admintimeout': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'int'},
                'admintimeout-override': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'authgrp': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                'cli-config': {'v_range': [['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'cli-diagnose': {'v_range': [['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'cli-exec': {'v_range': [['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'cli-get': {'v_range': [['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'cli-show': {'v_range': [['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'comments': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'str'},
                'ftviewgrp': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                'fwgrp': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write', 'custom'], 'type': 'str'},
                'fwgrp-permission': {
                    'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']],
                    'type': 'dict',
                    'options': {
                        'address': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'others': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'policy': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'schedule': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'service': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'packet-capture': {'v_range': [['7.4.8', '7.4.11']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'}
                    }
                },
                'loggrp': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write', 'custom'], 'type': 'str'},
                'loggrp-permission': {
                    'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']],
                    'type': 'dict',
                    'options': {
                        'config': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'data-access': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'report-access': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'threat-weight': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'}
                    }
                },
                'name': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'required': True, 'type': 'str'},
                'netgrp': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write', 'custom'], 'type': 'str'},
                'netgrp-permission': {
                    'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']],
                    'type': 'dict',
                    'options': {
                        'cfg': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'packet-capture': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'route-cfg': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'}
                    }
                },
                'scope': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['vdom', 'global'], 'type': 'str'},
                'secfabgrp': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write', 'custom'], 'type': 'str'},
                'sysgrp': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write', 'custom'], 'type': 'str'},
                'sysgrp-permission': {
                    'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']],
                    'type': 'dict',
                    'options': {
                        'admin': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'cfg': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'mnt': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'upd': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'}
                    }
                },
                'system-diagnostics': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'system-execute-ssh': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'system-execute-telnet': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'utmgrp': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write', 'custom'], 'type': 'str'},
                'utmgrp-permission': {
                    'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']],
                    'type': 'dict',
                    'options': {
                        'antivirus': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'application-control': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'casb': {'v_range': [['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'data-leak-prevention': {
                            'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']],
                            'choices': ['none', 'read', 'read-write'],
                            'type': 'str'
                        },
                        'dlp': {'v_range': [['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'dnsfilter': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'emailfilter': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'endpoint-control': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'file-filter': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'icap': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'ips': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'mmsgtp': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'videofilter': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'virtual-patch': {'v_range': [['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'voip': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'waf': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'webfilter': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'data-loss-prevention': {
                            'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']],
                            'choices': ['none', 'read', 'read-write'],
                            'type': 'str'
                        },
                        'spamfilter': {'v_range': [['7.4.8', '7.4.11']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'telemetry': {'v_range': [['7.6.4', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'}
                    }
                },
                'vpngrp': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                'wanoptgrp': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                'wifi': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                'admingrp': {'v_range': [['7.4.8', '7.4.11']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                'certgrp': {'v_range': [['7.4.8', '7.4.11']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                'routegrp': {'v_range': [['7.4.8', '7.4.11']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                'mntgrp': {'v_range': [['7.4.8', '7.4.11']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                'updategrp': {'v_range': [['7.4.8', '7.4.11']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                'secfabgrp-permission': {
                    'v_range': [['7.6.5', '']],
                    'type': 'dict',
                    'options': {
                        'csffoo': {'v_range': [['7.6.5', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'csfsys': {'v_range': [['7.6.5', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'},
                        'mmsgtp': {'v_range': [['7.6.5', '']], 'choices': ['none', 'read', 'read-write'], 'type': 'str'}
                    }
                },
                'gui-ai-assistant': {'v_range': [['8.0.0', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'gui-custom-theme': {'v_range': [['8.0.0', '']], 'type': 'list', 'elements': 'str'},
                'gui-theme': {
                    'v_range': [['8.0.0', '']],
                    'choices': [
                        'melongene', 'mariner', 'neutrino', 'jade', 'graphite', 'dark-matter', 'onyx', 'eclipse', 'retro', 'jet-stream',
                        'security-fabric', 'none'
                    ],
                    'type': 'str'
                },
                'gui-theme-type': {'v_range': [['8.0.0', '']], 'choices': ['predefined', 'custom'], 'type': 'str'},
                'gui-custom-table-menu-style': {'v_range': [['8.0.1', '']], 'choices': ['inline', 'bottom', 'top'], 'type': 'str'},
                'gui-table-menu-style-type': {'v_range': [['8.0.1', '']], 'choices': ['custom', 'inherit'], 'type': 'str'}
            }
        }
    }

    module_option_spec = get_module_arg_spec('full crud')
    module_arg_spec.update(module_option_spec)
    check_galaxy_version(module_arg_spec)
    module = AnsibleModule(argument_spec=check_parameter_bypass(module_arg_spec, 'system_accprofile'),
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
