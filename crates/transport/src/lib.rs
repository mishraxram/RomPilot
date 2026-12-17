#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};
use thiserror::Error;

const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const LIFELINE_COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const PIPE_DRAIN_GRACE: Duration = Duration::from_millis(100);

/// State token reported by `adb devices -l` when the device is in recovery sideload mode.
pub const ADB_SIDELOAD_STATE_LABEL: &str = "sideload";
const SHELL_METACHARS: &[char] = &[';', '&', '|', '$', '`', '(', ')', '<', '>', '\\', '\'', '"'];
const CRITICAL_PARTITIONS_S8: &[&str] = &[
    "bootloader",
    "radio",
    "modem",
    "xbl",
    "xbl_config",
    "abl",
    "tz",
    "hyp",
    "devcfg",
    "pmic",
    "aop",
    "keymaster",
    "qupfw",
    "uefisecapp",
    "shrm",
    "cpucp",
    "featenabler",
    "imagefv",
    "multiimgoem",
    "multiimgqti",
    "frp",
    "persist",
    "devinfo",
    "modemst1",
    "modemst2",
    "fsg",
    "fsc",
    "efs",
    "nvram",
    "sbl1",
    "rpm",
    "preloader",
    "lk",
    "pvmfw",
    "super",
];

/// Typed, strongly classified command intent for [`CommandSpec`] (S11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportAction {
    AdbDevices,
    AdbGetprop,
    AdbDumpsysBattery,
    AdbMdnsCheck,
    AdbMdnsServices,
    AdbPair,
    AdbConnect,
    AdbDisconnect,
    AdbPull,
    AdbPush,
    AdbRebootBootloader,
    AdbSideload,
    AdbReboot,
    FastbootDevices,
    FastbootGetvar,
    FastbootFlashingUnlock,
    FastbootOemGetUnlockData,
    FastbootOemUnlock,
    FastbootFlashPartition,
    FastbootSetActive,
    FastbootRebootBootloader,
    FastbootRebootRecovery,
    FastbootReboot,
    Other,
}

/// External CLI tool invoked by the transport layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportProgram {
    Adb,
    Fastboot,
}

impl TransportProgram {
    /// Returns the executable name for this transport program.
    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Adb => "adb",
            Self::Fastboot => "fastboot",
        }
    }
}

impl fmt::Display for TransportProgram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.binary_name())
    }
}

/// Typed, argument-array command specification executed by [`Transport`].
///
/// Fields are intentionally private and `Deserialize` is withheld so every
/// instance must come from a validated constructor enforcing S7/S8/S11.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct CommandSpec {
    program: TransportProgram,
    args: Vec<String>,
    read_only: bool,
}

impl fmt::Debug for CommandSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_args: Vec<&str> = match (self.program, self.args.as_slice()) {
            (TransportProgram::Adb, [cmd, ep, _code]) if cmd == "pair" => {
                vec![cmd.as_str(), ep.as_str(), "[REDACTED]"]
            }
            (TransportProgram::Fastboot, [oem, unlock, _key])
                if oem == "oem" && unlock == "unlock" =>
            {
                vec![oem.as_str(), unlock.as_str(), "[REDACTED]"]
            }
            (TransportProgram::Fastboot, [dash_s, _target, oem, unlock, _key])
                if dash_s == "-s" && oem == "oem" && unlock == "unlock" =>
            {
                vec![
                    dash_s.as_str(),
                    "[REDACTED]",
                    oem.as_str(),
                    unlock.as_str(),
                    "[REDACTED]",
                ]
            }
            _ => self
                .args
                .iter()
                .enumerate()
                .map(|(idx, arg)| {
                    if idx > 0 && self.args.get(idx - 1).map(String::as_str) == Some("-s") {
                        "[REDACTED]"
                    } else {
                        arg.as_str()
                    }
                })
                .collect(),
        };
        f.debug_struct("CommandSpec")
            .field("program", &self.program)
            .field("action", &self.action_kind())
            .field("args", &redacted_args)
            .field("read_only", &self.read_only)
            .finish()
    }
}

impl CommandSpec {
    /// Returns the target CLI program for this command specification.
    pub fn program(&self) -> TransportProgram {
        self.program
    }

    /// Returns the validated argument array passed directly without a shell.
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Returns whether this command is marked read-only.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }
    /// Builds a read-only `adb shell getprop <key>` specification after validating `key`.
    pub fn adb_getprop(key: &str) -> Result<Self, TransportError> {
        Self::adb_getprop_for(None, key)
    }

    /// Builds a read-only `adb [-s <target>] shell getprop <key>` specification.
    pub fn adb_getprop_for(target: Option<&str>, key: &str) -> Result<Self, TransportError> {
        validate_identifier(key, "adb getprop key")?;
        let mut args = Vec::with_capacity(5);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("shell".to_string());
        args.push("getprop".to_string());
        args.push(key.to_string());
        Ok(Self {
            program: TransportProgram::Adb,
            args,
            read_only: true,
        })
    }

    /// Builds a read-only `adb shell dumpsys battery` specification.
    pub fn adb_dumpsys_battery() -> Self {
        Self {
            program: TransportProgram::Adb,
            args: vec![
                "shell".to_string(),
                "dumpsys".to_string(),
                "battery".to_string(),
            ],
            read_only: true,
        }
    }

    /// Builds a read-only `adb [-s <target>] shell dumpsys battery` specification.
    pub fn adb_dumpsys_battery_for(target: Option<&str>) -> Result<Self, TransportError> {
        let mut args = Vec::with_capacity(5);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("shell".to_string());
        args.push("dumpsys".to_string());
        args.push("battery".to_string());
        Ok(Self {
            program: TransportProgram::Adb,
            args,
            read_only: true,
        })
    }

    /// Builds a read-only `adb devices -l` specification.
    pub fn adb_devices() -> Self {
        Self {
            program: TransportProgram::Adb,
            args: vec!["devices".to_string(), "-l".to_string()],
            read_only: true,
        }
    }

    /// Builds a read-only `adb mdns check` specification.
    pub fn adb_mdns_check() -> Self {
        Self {
            program: TransportProgram::Adb,
            args: vec!["mdns".to_string(), "check".to_string()],
            read_only: true,
        }
    }

    /// Builds a read-only `adb mdns services` specification.
    pub fn adb_mdns_services() -> Self {
        Self {
            program: TransportProgram::Adb,
            args: vec!["mdns".to_string(), "services".to_string()],
            read_only: true,
        }
    }

    /// Builds a Scout-allowed `adb pair <endpoint> <pairing_code>` specification.
    pub fn adb_pair(endpoint: &str, pairing_code: &str) -> Result<Self, TransportError> {
        validate_host_port(endpoint)?;
        validate_pairing_code(pairing_code)?;
        Ok(Self {
            program: TransportProgram::Adb,
            args: vec![
                "pair".to_string(),
                endpoint.to_string(),
                pairing_code.to_string(),
            ],
            read_only: true,
        })
    }

    /// Builds a Scout-allowed `adb connect <endpoint>` specification.
    pub fn adb_connect(endpoint: &str) -> Result<Self, TransportError> {
        validate_host_port(endpoint)?;
        Ok(Self {
            program: TransportProgram::Adb,
            args: vec!["connect".to_string(), endpoint.to_string()],
            read_only: true,
        })
    }

    /// Builds a Scout-allowed `adb disconnect [<endpoint>]` specification.
    pub fn adb_disconnect(endpoint: Option<&str>) -> Result<Self, TransportError> {
        let mut args = vec!["disconnect".to_string()];
        if let Some(ep) = endpoint {
            validate_host_port(ep)?;
            args.push(ep.to_string());
        }
        Ok(Self {
            program: TransportProgram::Adb,
            args,
            read_only: true,
        })
    }

    /// Builds a read-only `fastboot getvar <var>` specification after validating `var`.
    pub fn fastboot_getvar(var: &str) -> Result<Self, TransportError> {
        Self::fastboot_getvar_for(None, var)
    }

    /// Builds a read-only `fastboot [-s <target>] getvar <var>` specification.
    pub fn fastboot_getvar_for(target: Option<&str>, var: &str) -> Result<Self, TransportError> {
        validate_identifier(var, "fastboot getvar variable")?;
        let mut args = Vec::with_capacity(4);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("getvar".to_string());
        args.push(var.to_string());
        Ok(Self {
            program: TransportProgram::Fastboot,
            args,
            read_only: true,
        })
    }

    /// Builds a read-only `fastboot devices -l` specification.
    pub fn fastboot_devices() -> Self {
        Self {
            program: TransportProgram::Fastboot,
            args: vec!["devices".to_string(), "-l".to_string()],
            read_only: true,
        }
    }

    /// Builds an `adb [-s <target>] reboot bootloader` specification for USB Lifeline recovery.
    pub fn adb_reboot_bootloader(target: Option<&str>) -> Result<Self, TransportError> {
        let mut args = Vec::with_capacity(4);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("reboot".to_string());
        args.push("bootloader".to_string());
        Ok(Self {
            program: TransportProgram::Adb,
            args,
            read_only: false,
        })
    }

    /// Builds a `fastboot [-s <target>] reboot-bootloader` specification.
    pub fn fastboot_reboot_bootloader(target: Option<&str>) -> Result<Self, TransportError> {
        let mut args = Vec::with_capacity(3);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("reboot-bootloader".to_string());
        Ok(Self {
            program: TransportProgram::Fastboot,
            args,
            read_only: false,
        })
    }

    /// Builds a `fastboot [-s <target>] reboot` specification.
    pub fn fastboot_reboot(target: Option<&str>) -> Result<Self, TransportError> {
        let mut args = Vec::with_capacity(3);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("reboot".to_string());
        Ok(Self {
            program: TransportProgram::Fastboot,
            args,
            read_only: false,
        })
    }

    /// Builds a `fastboot [-s <target>] flashing unlock` specification (S7: never relocks).
    pub fn fastboot_flashing_unlock(target: Option<&str>) -> Result<Self, TransportError> {
        let mut args = Vec::with_capacity(4);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("flashing".to_string());
        args.push("unlock".to_string());
        Ok(Self {
            program: TransportProgram::Fastboot,
            args,
            read_only: false,
        })
    }

    /// Builds a read-only `fastboot [-s <target>] oem get_unlock_data` specification (Motorola).
    ///
    /// Intentionally NOT allowlisted in [`Self::validate_scout_safe`].
    pub fn fastboot_oem_get_unlock_data(target: Option<&str>) -> Result<Self, TransportError> {
        let mut args = Vec::with_capacity(4);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("oem".to_string());
        args.push("get_unlock_data".to_string());
        Ok(Self {
            program: TransportProgram::Fastboot,
            args,
            read_only: true,
        })
    }

    /// Builds a `fastboot [-s <target>] oem unlock <unlock_key>` specification (Motorola; S7 never relocks).
    ///
    /// Intentionally NOT allowlisted in [`Self::validate_scout_safe`].
    pub fn fastboot_oem_unlock(
        target: Option<&str>,
        unlock_key: &str,
    ) -> Result<Self, TransportError> {
        validate_motorola_unlock_key(unlock_key)?;
        let mut args = Vec::with_capacity(5);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("oem".to_string());
        args.push("unlock".to_string());
        args.push(unlock_key.to_string());
        Ok(Self {
            program: TransportProgram::Fastboot,
            args,
            read_only: false,
        })
    }

    /// Builds a `fastboot [-s <target>] reboot recovery` specification.
    pub fn fastboot_reboot_recovery(target: Option<&str>) -> Result<Self, TransportError> {
        let mut args = Vec::with_capacity(4);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("reboot".to_string());
        args.push("recovery".to_string());
        Ok(Self {
            program: TransportProgram::Fastboot,
            args,
            read_only: false,
        })
    }

    /// Builds an `adb [-s <target>] sideload <rom_zip_path>` specification for verified custom ROMs.
    pub fn adb_sideload(target: Option<&str>, rom_zip_path: &str) -> Result<Self, TransportError> {
        validate_local_path_arg(rom_zip_path)?;
        let mut args = Vec::with_capacity(4);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("sideload".to_string());
        args.push(rom_zip_path.to_string());
        Ok(Self {
            program: TransportProgram::Adb,
            args,
            read_only: false,
        })
    }

    /// Builds an `adb [-s <target>] reboot` specification to boot into the newly installed system.
    pub fn adb_reboot(target: Option<&str>) -> Result<Self, TransportError> {
        let mut args = Vec::with_capacity(3);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("reboot".to_string());
        Ok(Self {
            program: TransportProgram::Adb,
            args,
            read_only: false,
        })
    }

    /// Builds a `fastboot [-s <target>] set_active <slot>` specification for `"a"` or `"b"`.
    pub fn fastboot_set_active(target: Option<&str>, slot: &str) -> Result<Self, TransportError> {
        if slot != "a" && slot != "b" {
            return Err(TransportError::InvalidArgument(format!(
                "slot must be 'a' or 'b', got '{slot}'"
            )));
        }
        let mut args = Vec::with_capacity(4);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("set_active".to_string());
        args.push(slot.to_string());
        Ok(Self {
            program: TransportProgram::Fastboot,
            args,
            read_only: false,
        })
    }

    /// Builds a `fastboot [-s <target>] flash <partition> <image_path>` specification.
    ///
    /// Enforces S8: bootloader/modem/radio partitions are rejected unless
    /// `allow_critical_partition` is explicitly `true` from a reviewed recipe.
    pub fn fastboot_flash_image(
        target: Option<&str>,
        partition: &str,
        image_path: &str,
        allow_critical_partition: bool,
    ) -> Result<Self, TransportError> {
        validate_partition_name(partition)?;
        if is_critical_bootloader_or_modem_partition(partition) && !allow_critical_partition {
            return Err(TransportError::CriticalPartitionBlocked(
                partition.to_string(),
            ));
        }
        validate_local_path_arg(image_path)?;
        let mut args = Vec::with_capacity(5);
        if let Some(serial) = target {
            validate_target(serial)?;
            args.push("-s".to_string());
            args.push(serial.to_string());
        }
        args.push("flash".to_string());
        args.push(partition.to_string());
        args.push(image_path.to_string());
        Ok(Self {
            program: TransportProgram::Fastboot,
            args,
            read_only: false,
        })
    }

    /// Returns the typed [`TransportAction`] classification of this command specification.
    pub fn action_kind(&self) -> TransportAction {
        let refs: Vec<&str> = self.args.iter().map(String::as_str).collect();
        match (self.program, refs.as_slice()) {
            (TransportProgram::Adb, ["devices"]) | (TransportProgram::Adb, ["devices", "-l"]) => {
                TransportAction::AdbDevices
            }
            (TransportProgram::Adb, ["shell", "getprop", _])
            | (TransportProgram::Adb, ["-s", _, "shell", "getprop", _]) => {
                TransportAction::AdbGetprop
            }
            (TransportProgram::Adb, ["shell", "dumpsys", "battery"])
            | (TransportProgram::Adb, ["-s", _, "shell", "dumpsys", "battery"]) => {
                TransportAction::AdbDumpsysBattery
            }
            (TransportProgram::Adb, ["mdns", "check"]) => TransportAction::AdbMdnsCheck,
            (TransportProgram::Adb, ["mdns", "services"]) => TransportAction::AdbMdnsServices,
            (TransportProgram::Adb, ["pair", _, _]) => TransportAction::AdbPair,
            (TransportProgram::Adb, ["connect", _]) => TransportAction::AdbConnect,
            (TransportProgram::Adb, ["disconnect"])
            | (TransportProgram::Adb, ["disconnect", _]) => TransportAction::AdbDisconnect,
            (TransportProgram::Adb, ["pull", _, _])
            | (TransportProgram::Adb, ["-s", _, "pull", _, _]) => TransportAction::AdbPull,
            (TransportProgram::Adb, ["push", _, _])
            | (TransportProgram::Adb, ["-s", _, "push", _, _]) => TransportAction::AdbPush,
            (TransportProgram::Adb, ["reboot", "bootloader"])
            | (TransportProgram::Adb, ["-s", _, "reboot", "bootloader"]) => {
                TransportAction::AdbRebootBootloader
            }
            (TransportProgram::Adb, ["sideload", _])
            | (TransportProgram::Adb, ["-s", _, "sideload", _]) => TransportAction::AdbSideload,
            (TransportProgram::Adb, ["reboot"]) | (TransportProgram::Adb, ["-s", _, "reboot"]) => {
                TransportAction::AdbReboot
            }
            (TransportProgram::Fastboot, ["devices"])
            | (TransportProgram::Fastboot, ["devices", "-l"]) => TransportAction::FastbootDevices,
            (TransportProgram::Fastboot, ["getvar", _])
            | (TransportProgram::Fastboot, ["-s", _, "getvar", _]) => {
                TransportAction::FastbootGetvar
            }
            (TransportProgram::Fastboot, ["flashing", "unlock"])
            | (TransportProgram::Fastboot, ["-s", _, "flashing", "unlock"]) => {
                TransportAction::FastbootFlashingUnlock
            }
            (TransportProgram::Fastboot, ["oem", "get_unlock_data"])
            | (TransportProgram::Fastboot, ["-s", _, "oem", "get_unlock_data"]) => {
                TransportAction::FastbootOemGetUnlockData
            }
            (TransportProgram::Fastboot, ["oem", "unlock", _])
            | (TransportProgram::Fastboot, ["-s", _, "oem", "unlock", _]) => {
                TransportAction::FastbootOemUnlock
            }
            (TransportProgram::Fastboot, ["flash", _, _])
            | (TransportProgram::Fastboot, ["-s", _, "flash", _, _]) => {
                TransportAction::FastbootFlashPartition
            }
            (TransportProgram::Fastboot, ["set_active", _])
            | (TransportProgram::Fastboot, ["-s", _, "set_active", _]) => {
                TransportAction::FastbootSetActive
            }
            (TransportProgram::Fastboot, ["reboot-bootloader"])
            | (TransportProgram::Fastboot, ["-s", _, "reboot-bootloader"]) => {
                TransportAction::FastbootRebootBootloader
            }
            (TransportProgram::Fastboot, ["reboot", "recovery"])
            | (TransportProgram::Fastboot, ["-s", _, "reboot", "recovery"]) => {
                TransportAction::FastbootRebootRecovery
            }
            (TransportProgram::Fastboot, ["reboot"])
            | (TransportProgram::Fastboot, ["-s", _, "reboot"]) => TransportAction::FastbootReboot,
            _ => TransportAction::Other,
        }
    }

    /// Returns the requested variable name if this is a `fastboot getvar` command.
    pub fn fastboot_var_name(&self) -> Option<&str> {
        let refs: Vec<&str> = self.args.iter().map(String::as_str).collect();
        match (self.program, refs.as_slice()) {
            (TransportProgram::Fastboot, ["getvar", var])
            | (TransportProgram::Fastboot, ["-s", _, "getvar", var]) => Some(*var),
            _ => None,
        }
    }

    /// Returns `(target, partition, image_path)` if this is a `fastboot flash` command.
    pub fn fastboot_flash_args(&self) -> Option<(Option<&str>, &str, &str)> {
        let refs: Vec<&str> = self.args.iter().map(String::as_str).collect();
        match (self.program, refs.as_slice()) {
            (TransportProgram::Fastboot, ["flash", part, img]) => Some((None, *part, *img)),
            (TransportProgram::Fastboot, ["-s", target, "flash", part, img]) => {
                Some((Some(*target), *part, *img))
            }
            _ => None,
        }
    }

    /// Returns the requested slot (`"a"` or `"b"`) if this is a `fastboot set_active` command.
    pub fn fastboot_slot_arg(&self) -> Option<&str> {
        let refs: Vec<&str> = self.args.iter().map(String::as_str).collect();
        match (self.program, refs.as_slice()) {
            (TransportProgram::Fastboot, ["set_active", slot])
            | (TransportProgram::Fastboot, ["-s", _, "set_active", slot]) => Some(*slot),
            _ => None,
        }
    }

    /// Builds a Vault-only `adb pull <remote_path> <local_path>` specification.
    ///
    /// Intentionally NOT allowlisted in [`Self::validate_scout_safe`].
    pub fn adb_pull(
        target: Option<&str>,
        remote_path: &str,
        local_path: &str,
    ) -> Result<Self, TransportError> {
        validate_android_media_path(remote_path)?;
        validate_local_path_arg(local_path)?;
        let mut args = Vec::new();
        if let Some(t) = target {
            validate_target(t)?;
            args.push("-s".to_string());
            args.push(t.to_string());
        }
        args.push("pull".to_string());
        args.push(remote_path.to_string());
        args.push(local_path.to_string());
        Ok(Self {
            program: TransportProgram::Adb,
            args,
            read_only: true,
        })
    }

    /// Builds a Vault-only `adb push <local_path> <remote_path>` specification for verified backup restore.
    ///
    /// Intentionally NOT allowlisted in [`Self::validate_scout_safe`].
    pub fn adb_push(
        target: Option<&str>,
        local_path: &str,
        remote_path: &str,
    ) -> Result<Self, TransportError> {
        validate_local_path_arg(local_path)?;
        validate_android_media_path(remote_path)?;
        let mut args = Vec::new();
        if let Some(t) = target {
            validate_target(t)?;
            args.push("-s".to_string());
            args.push(t.to_string());
        }
        args.push("push".to_string());
        args.push(local_path.to_string());
        args.push(remote_path.to_string());
        Ok(Self {
            program: TransportProgram::Adb,
            args,
            read_only: false,
        })
    }

    /// Verifies that this command is strictly allowlisted for read-only v0.1 Scout usage.
    pub fn validate_scout_safe(&self) -> Result<(), TransportError> {
        let action = self.action_kind();
        if !self.read_only {
            return Err(TransportError::WriteCommandBlocked(format!(
                "{} {action:?} (read_only=false)",
                self.program
            )));
        }

        let refs: Vec<&str> = self.args.iter().map(String::as_str).collect();
        let allowed = match (self.program, refs.as_slice()) {
            (TransportProgram::Adb, ["devices"])
            | (TransportProgram::Adb, ["devices", "-l"])
            | (TransportProgram::Adb, ["mdns", "check"])
            | (TransportProgram::Adb, ["mdns", "services"])
            | (TransportProgram::Adb, ["disconnect"])
            | (TransportProgram::Adb, ["shell", "dumpsys", "battery"])
            | (TransportProgram::Fastboot, ["devices"])
            | (TransportProgram::Fastboot, ["devices", "-l"]) => Ok(()),

            (TransportProgram::Adb, ["pair", endpoint, code]) => {
                validate_host_port(endpoint).and_then(|()| validate_pairing_code(code))
            }
            (TransportProgram::Adb, ["connect", endpoint])
            | (TransportProgram::Adb, ["disconnect", endpoint]) => validate_host_port(endpoint),

            (TransportProgram::Adb, ["shell", "getprop", key]) => {
                validate_identifier(key, "adb getprop key")
            }
            (TransportProgram::Adb, ["-s", target, "shell", "getprop", key]) => {
                validate_target(target).and_then(|()| validate_identifier(key, "adb getprop key"))
            }
            (TransportProgram::Adb, ["-s", target, "shell", "dumpsys", "battery"]) => {
                validate_target(target)
            }
            (TransportProgram::Fastboot, ["getvar", var]) => {
                validate_identifier(var, "fastboot getvar variable")
            }
            (TransportProgram::Fastboot, ["-s", target, "getvar", var]) => validate_target(target)
                .and_then(|()| validate_identifier(var, "fastboot getvar variable")),
            _ => {
                return Err(TransportError::WriteCommandBlocked(format!(
                    "{} {action:?}",
                    self.program
                )));
            }
        };

        allowed.map_err(|err| {
            TransportError::WriteCommandBlocked(format!("{} {action:?}: {err}", self.program))
        })
    }
}

/// Captured process exit status and output streams from executing a [`CommandSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Errors returned by [`Transport`] implementations or specification builders.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("failed to spawn {0}")]
    SpawnFailed(String),
    #[error("{program} exited with status {code}: {stderr}")]
    NonZeroExit {
        program: String,
        code: i32,
        stderr: String,
    },
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid transport argument: {0}")]
    InvalidArgument(String),
    #[error("device disconnected")]
    Disconnected,
    #[error("transport operation timed out")]
    Timeout,
    #[error("write or unallowlisted command blocked in read-only mode: {0}")]
    WriteCommandBlocked(String),
    #[error(
        "critical bootloader/modem partition '{0}' blocked without reviewed recipe permission (S8)"
    )]
    CriticalPartitionBlocked(String),
}

/// Boundary trait for executing typed device commands without exposing shell invocation.
pub trait Transport {
    fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError>;
}

/// Production [`Transport`] that spawns `adb` or `fastboot` directly via argument arrays
/// using resolved absolute executable paths (never bare names or CWD lookups).
#[derive(Debug, Clone)]
pub struct ProcessTransport {
    timeout: Duration,
    scout_only: bool,
    managed_platform_tools_dir: Option<PathBuf>,
}

impl Default for ProcessTransport {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_COMMAND_TIMEOUT,
            scout_only: false,
            managed_platform_tools_dir: None,
        }
    }
}

impl ProcessTransport {
    /// Creates a [`ProcessTransport`] enforcing `timeout` on every spawned subprocess.
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            timeout,
            scout_only: false,
            managed_platform_tools_dir: None,
        }
    }

    /// Creates a [`ProcessTransport`] restricted strictly to Scout allowlisted commands.
    pub fn scout_readonly() -> Self {
        Self {
            timeout: DEFAULT_COMMAND_TIMEOUT,
            scout_only: true,
            managed_platform_tools_dir: None,
        }
    }

    /// Creates a Scout-restricted [`ProcessTransport`] pinned to a managed `platform-tools` directory.
    pub fn scout_readonly_with_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            timeout: DEFAULT_COMMAND_TIMEOUT,
            scout_only: true,
            managed_platform_tools_dir: Some(dir.into()),
        }
    }

    /// Creates a [`ProcessTransport`] configured with a longer timeout for USB Lifeline operations.
    pub fn with_lifeline_timeout() -> Self {
        Self {
            timeout: LIFELINE_COMMAND_TIMEOUT,
            scout_only: false,
            managed_platform_tools_dir: None,
        }
    }

    /// Creates a Scout-restricted [`ProcessTransport`] with a custom per-command timeout.
    pub fn with_timeout_scout(timeout: Duration) -> Self {
        Self {
            timeout,
            scout_only: true,
            managed_platform_tools_dir: None,
        }
    }

    /// Restricts executable resolution strictly to `dir` (must be an absolute directory).
    pub fn with_platform_tools_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.managed_platform_tools_dir = Some(dir.into());
        self
    }

    /// Returns whether this transport enforces the Scout read-only allowlist.
    pub fn is_scout_only(&self) -> bool {
        self.scout_only
    }

    /// Returns the configured per-command execution timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Returns the managed `platform-tools` directory if explicitly pinned.
    pub fn managed_platform_tools_dir(&self) -> Option<&Path> {
        self.managed_platform_tools_dir.as_deref()
    }
}

/// Returns the platform-specific executable file name (`adb` / `adb.exe`).
pub fn platform_executable_name(program: TransportProgram) -> &'static str {
    #[cfg(windows)]
    {
        match program {
            TransportProgram::Adb => "adb.exe",
            TransportProgram::Fastboot => "fastboot.exe",
        }
    }
    #[cfg(not(windows))]
    {
        program.binary_name()
    }
}

fn is_executable_regular_file(meta: &std::fs::Metadata) -> bool {
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Resolves `program` to an absolute, non-CWD executable file path.
///
/// When `managed_dir` is `Some`, ONLY that directory is inspected and symlinks are refused.
/// When `managed_dir` is `None`, only strictly absolute, non-CWD `PATH` directories are searched.
pub fn resolve_trusted_executable(
    program: TransportProgram,
    managed_dir: Option<&Path>,
) -> Result<PathBuf, TransportError> {
    let cwd = std::env::current_dir().ok();
    let path_env = std::env::var_os("PATH");
    resolve_executable_with_env(program, managed_dir, path_env.as_deref(), cwd.as_deref())
}

fn resolve_executable_with_env(
    program: TransportProgram,
    managed_dir: Option<&Path>,
    path_env: Option<&OsStr>,
    cwd: Option<&Path>,
) -> Result<PathBuf, TransportError> {
    let exe_name = platform_executable_name(program);
    let canonical_cwd = cwd.and_then(|dir| std::fs::canonicalize(dir).ok());

    if let Some(dir) = managed_dir {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            return Err(TransportError::SpawnFailed(format!(
                "{exe_name}: managed platform-tools directory must be an absolute path"
            )));
        }
        let dir_meta = std::fs::symlink_metadata(dir).map_err(|err| {
            TransportError::SpawnFailed(format!(
                "{exe_name}: cannot inspect managed directory '{}': {err}",
                dir.display()
            ))
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(TransportError::SpawnFailed(format!(
                "{exe_name}: managed directory '{}' must be a non-symlink directory",
                dir.display()
            )));
        }
        let canonical_dir = std::fs::canonicalize(dir).map_err(|err| {
            TransportError::SpawnFailed(format!(
                "{exe_name}: cannot canonicalize managed directory '{}': {err}",
                dir.display()
            ))
        })?;
        if canonical_cwd.as_deref() == Some(canonical_dir.as_path()) {
            return Err(TransportError::SpawnFailed(format!(
                "{exe_name}: refusing to resolve executable from current working directory"
            )));
        }

        let candidate = canonical_dir.join(exe_name);
        let file_meta = std::fs::symlink_metadata(&candidate).map_err(|err| {
            TransportError::SpawnFailed(format!(
                "{exe_name}: missing in managed platform-tools '{}': {err}",
                canonical_dir.display()
            ))
        })?;
        if file_meta.file_type().is_symlink() || !is_executable_regular_file(&file_meta) {
            return Err(TransportError::SpawnFailed(format!(
                "{exe_name}: target '{}' must be an executable non-symlink file",
                candidate.display()
            )));
        }
        let canonical_bin = std::fs::canonicalize(&candidate).map_err(|err| {
            TransportError::SpawnFailed(format!(
                "{exe_name}: failed to canonicalize '{}': {err}",
                candidate.display()
            ))
        })?;
        if !canonical_bin.is_absolute() || canonical_bin.parent() != Some(canonical_dir.as_path()) {
            return Err(TransportError::SpawnFailed(format!(
                "{exe_name}: resolved path escaped managed platform-tools directory"
            )));
        }
        return Ok(canonical_bin);
    }

    let raw_path = path_env.ok_or_else(|| {
        TransportError::SpawnFailed(format!(
            "{exe_name}: PATH is not set and managed platform-tools is not installed"
        ))
    })?;
    let mut visited = HashSet::new();
    for entry in std::env::split_paths(raw_path) {
        if entry.as_os_str().is_empty() || !entry.is_absolute() {
            continue;
        }
        let Ok(canonical_dir) = std::fs::canonicalize(&entry) else {
            continue;
        };
        if !visited.insert(canonical_dir.clone()) {
            continue;
        }
        if canonical_cwd.as_deref() == Some(canonical_dir.as_path()) {
            continue;
        }
        let candidate = canonical_dir.join(exe_name);
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !is_executable_regular_file(&meta) {
            continue;
        }
        let Ok(canonical_bin) = std::fs::canonicalize(&candidate) else {
            continue;
        };
        if !canonical_bin.is_absolute()
            || canonical_bin
                .parent()
                .is_some_and(|parent| canonical_cwd.as_deref() == Some(parent))
        {
            continue;
        }
        return Ok(canonical_bin);
    }

    Err(TransportError::SpawnFailed(format!(
        "{exe_name}: executable not found in verified absolute non-CWD PATH entries; install Google platform-tools first"
    )))
}

impl Transport for ProcessTransport {
    fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
        if self.scout_only {
            spec.validate_scout_safe()?;
        }

        let resolved_bin =
            resolve_trusted_executable(spec.program, self.managed_platform_tools_dir.as_deref())?;
        if !resolved_bin.is_absolute() {
            return Err(TransportError::SpawnFailed(format!(
                "{}: resolved binary path must be absolute",
                spec.program.binary_name()
            )));
        }

        let mut child = std::process::Command::new(&resolved_bin)
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| {
                TransportError::SpawnFailed(format!("{}: {err}", resolved_bin.display()))
            })?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        // shortcut: a reader stays alive while a grandchild holds its pipe; use non-blocking
        // reads if such leftover threads ever pile up.
        let stdout_rx = spawn_pipe_reader(stdout_pipe);
        let stderr_rx = spawn_pipe_reader(stderr_pipe);

        let deadline = Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait()? {
                Some(status) => break status,
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(TransportError::Timeout);
                }
                None => std::thread::sleep(POLL_INTERVAL),
            }
        };

        let stdout_bytes = recv_pipe(&stdout_rx, deadline)?;
        let stderr_bytes = recv_pipe(&stderr_rx, deadline)?;
        let status_code = status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
        let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

        if !status.success() {
            return Err(TransportError::NonZeroExit {
                program: resolved_bin.display().to_string(),
                code: status_code,
                stderr,
            });
        }

        Ok(CommandOutput {
            status_code,
            stdout,
            stderr,
        })
    }
}

fn read_pipe<R: Read>(pipe: Option<R>) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    if let Some(mut reader) = pipe {
        reader.read_to_end(&mut buf)?;
    }
    Ok(buf)
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
) -> Receiver<std::io::Result<Vec<u8>>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // The receiver is gone if the command already timed out.
        let _ = tx.send(read_pipe(pipe));
    });
    rx
}

fn recv_pipe(
    rx: &Receiver<std::io::Result<Vec<u8>>>,
    deadline: Instant,
) -> Result<Vec<u8>, TransportError> {
    // A command that exits right at the deadline still gets a moment to drain.
    let wait = deadline
        .saturating_duration_since(Instant::now())
        .max(PIPE_DRAIN_GRACE);
    match rx.recv_timeout(wait) {
        Ok(result) => Ok(result?),
        Err(RecvTimeoutError::Timeout) => Err(TransportError::Timeout),
        Err(RecvTimeoutError::Disconnected) => Err(TransportError::Io(std::io::Error::other(
            "transport output reader panicked",
        ))),
    }
}

fn reject_common_bad_chars(value: &str, label: &str) -> Result<(), TransportError> {
    if value.is_empty() {
        return Err(TransportError::InvalidArgument(format!(
            "{label} must not be empty"
        )));
    }
    if value.starts_with('-') {
        return Err(TransportError::InvalidArgument(format!(
            "{label} must not start with '-'"
        )));
    }
    if value
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || SHELL_METACHARS.contains(&c))
    {
        return Err(TransportError::InvalidArgument(format!(
            "{label} contains whitespace, control, or shell characters"
        )));
    }
    Ok(())
}

fn validate_identifier(value: &str, label: &str) -> Result<(), TransportError> {
    reject_common_bad_chars(value, label)?;
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(TransportError::InvalidArgument(format!(
            "{label} contains invalid characters"
        )));
    }
    Ok(())
}

fn validate_target(target: &str) -> Result<(), TransportError> {
    reject_common_bad_chars(target, "adb target")?;
    if !target
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
    {
        return Err(TransportError::InvalidArgument(
            "adb target contains invalid characters".to_string(),
        ));
    }
    Ok(())
}

fn validate_host_port(endpoint: &str) -> Result<(), TransportError> {
    reject_common_bad_chars(endpoint, "endpoint")?;
    let (host, port_str) = endpoint.rsplit_once(':').ok_or_else(|| {
        TransportError::InvalidArgument("endpoint must be in host:port format".to_string())
    })?;

    if port_str.is_empty() || port_str.len() > 5 || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TransportError::InvalidArgument(
            "endpoint port must be a valid TCP port".to_string(),
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| TransportError::InvalidArgument("endpoint port out of range".to_string()))?;
    if port == 0 {
        return Err(TransportError::InvalidArgument(
            "endpoint port must be non-zero".to_string(),
        ));
    }

    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        if inner.is_empty()
            || !inner.contains(':')
            || inner.starts_with('-')
            || !inner
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '%' | '_' | '-'))
        {
            return Err(TransportError::InvalidArgument(
                "endpoint IPv6 host is invalid".to_string(),
            ));
        }
        return Ok(());
    }

    if host.is_empty()
        || host.starts_with('-')
        || host.contains(':')
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(TransportError::InvalidArgument(
            "endpoint host contains invalid characters".to_string(),
        ));
    }

    Ok(())
}

fn validate_pairing_code(code: &str) -> Result<(), TransportError> {
    reject_common_bad_chars(code, "pairing code")?;
    if code.len() > 64 || !code.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(TransportError::InvalidArgument(
            "pairing code must be 1..=64 printable ASCII non-whitespace characters".to_string(),
        ));
    }
    Ok(())
}

fn validate_motorola_unlock_key(unlock_key: &str) -> Result<(), TransportError> {
    reject_common_bad_chars(unlock_key, "motorola unlock key")?;
    if !(16..=32).contains(&unlock_key.len())
        || !unlock_key
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'0'..=b'9'))
    {
        return Err(TransportError::InvalidArgument(
            "motorola unlock key must be 16..=32 ASCII uppercase alphanumeric [A-Z0-9] characters"
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_android_media_path(path: &str) -> Result<(), TransportError> {
    reject_common_bad_chars(path, "android media path")?;
    if !path.starts_with("/sdcard/") || path.contains("..") || path.contains('\\') {
        return Err(TransportError::InvalidArgument(
            "android media path must stay under /sdcard/ without '..'".to_string(),
        ));
    }
    Ok(())
}

fn validate_local_path_arg(path: &str) -> Result<(), TransportError> {
    if path.is_empty() {
        return Err(TransportError::InvalidArgument(
            "local path must not be empty".to_string(),
        ));
    }
    if path.starts_with('-') {
        return Err(TransportError::InvalidArgument(
            "local path must not start with '-'".to_string(),
        ));
    }
    if path.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(TransportError::InvalidArgument(
            "local path must not contain '..' traversal segments".to_string(),
        ));
    }
    // Host filesystem paths on Windows and macOS legitimately contain '\', ':', '(', ')', "'", '&',
    // and spaces. Processes are spawned via argument arrays (never a shell), so only control chars
    // and shell command-chaining operators need to be blocked here.
    if path
        .chars()
        .any(|c| c.is_control() || matches!(c, ';' | '|' | '$' | '`' | '<' | '>' | '"'))
    {
        return Err(TransportError::InvalidArgument(
            "local path contains control or unsafe characters".to_string(),
        ));
    }
    Ok(())
}

/// Validates a partition identifier (lowercase ASCII alphanumerics + `_`, 1..=32 chars, no `-`).
pub fn validate_partition_name(partition: &str) -> Result<(), TransportError> {
    reject_common_bad_chars(partition, "partition name")?;
    if partition.len() > 32
        || !partition
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
    {
        return Err(TransportError::InvalidArgument(
            "partition name must be 1..=32 chars of [a-z0-9_]".to_string(),
        ));
    }
    Ok(())
}

/// Returns `true` when `partition` targets a bootloader, radio, or modem partition governed by S8.
pub fn is_critical_bootloader_or_modem_partition(partition: &str) -> bool {
    let base = partition
        .strip_suffix("_a")
        .or_else(|| partition.strip_suffix("_b"))
        .unwrap_or(partition);
    CRITICAL_PARTITIONS_S8.contains(&base)
}

#[cfg(test)]
mod tests {
    use super::{
        is_critical_bootloader_or_modem_partition, CommandSpec, ProcessTransport, Transport,
        TransportAction, TransportError, TransportProgram,
    };
    use std::time::Duration;

    #[cfg(unix)]
    fn assert_fake_adb_times_out(name: &str, script: &str) {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("rompilot-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let adb = dir.join("adb");
        std::fs::write(&adb, script).expect("fake adb");
        std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o755)).expect("chmod");

        let transport = ProcessTransport {
            timeout: Duration::from_millis(200),
            scout_only: false,
            managed_platform_tools_dir: Some(dir.clone()),
        };
        let started = std::time::Instant::now();
        let result = transport.execute(&CommandSpec::adb_devices());
        let elapsed = started.elapsed();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(matches!(result, Err(TransportError::Timeout)), "{result:?}");
        assert!(elapsed < Duration::from_secs(3), "blocked for {elapsed:?}");
    }

    #[cfg(unix)]
    #[test]
    fn timeout_returns_even_when_a_grandchild_holds_the_pipes() {
        assert_fake_adb_times_out("hung", "#!/bin/sh\nsleep 6 &\nsleep 6\n");
    }

    #[cfg(unix)]
    #[test]
    fn timeout_applies_after_exit_while_a_grandchild_holds_the_pipes() {
        assert_fake_adb_times_out("exited", "#!/bin/sh\nsleep 6 &\nexit 0\n");
    }

    #[test]
    fn process_transport_configures_non_zero_timeout_and_scout_mode() {
        let default_transport = ProcessTransport::default();
        assert!(default_transport.timeout() >= Duration::from_secs(1));
        assert!(!default_transport.is_scout_only());

        let custom = ProcessTransport::with_timeout(Duration::from_secs(3));
        assert_eq!(custom.timeout(), Duration::from_secs(3));
        assert!(!custom.is_scout_only());

        let scout = ProcessTransport::scout_readonly();
        assert!(scout.is_scout_only());

        let scout_custom = ProcessTransport::with_timeout_scout(Duration::from_secs(4));
        assert!(scout_custom.is_scout_only());
        assert_eq!(scout_custom.timeout(), Duration::from_secs(4));

        let lifeline = ProcessTransport::with_lifeline_timeout();
        assert!(!lifeline.is_scout_only());
        assert!(lifeline.timeout() >= Duration::from_secs(60));
    }

    #[test]
    fn lifeline_usb_specs_enforce_s8_slot_validation_and_scout_blocking() {
        let fb_devices = CommandSpec::fastboot_devices();
        assert!(fb_devices.read_only);
        assert!(fb_devices.validate_scout_safe().is_ok());
        assert_eq!(fb_devices.action_kind(), TransportAction::FastbootDevices);

        let targeted_var = CommandSpec::fastboot_getvar_for(Some("USB123"), "unlocked")
            .expect("valid fastboot getvar should succeed");
        assert!(targeted_var.validate_scout_safe().is_ok());
        assert_eq!(targeted_var.action_kind(), TransportAction::FastbootGetvar);
        assert_eq!(targeted_var.fastboot_var_name(), Some("unlocked"));

        let boot_write =
            CommandSpec::fastboot_flash_image(Some("USB123"), "boot_a", "/tmp/boot.img", false)
                .expect("non-critical boot partition should succeed");
        assert!(!boot_write.read_only);
        assert!(boot_write.validate_scout_safe().is_err());
        assert_eq!(
            boot_write.action_kind(),
            TransportAction::FastbootFlashPartition
        );
        assert_eq!(
            boot_write.fastboot_flash_args(),
            Some((Some("USB123"), "boot_a", "/tmp/boot.img"))
        );

        assert!(is_critical_bootloader_or_modem_partition("bootloader_a"));
        assert!(is_critical_bootloader_or_modem_partition("radio"));
        assert!(!is_critical_bootloader_or_modem_partition("boot_a"));

        // S8: block bootloader/modem/critical writes unless reviewed recipe explicitly sets allow_critical_partition.
        for crit in [
            "bootloader",
            "bootloader_a",
            "radio_b",
            "modem",
            "frp",
            "persist",
            "devinfo",
            "modemst1",
            "efs",
            "nvram",
            "pvmfw",
            "super",
        ] {
            assert!(matches!(
                CommandSpec::fastboot_flash_image(None, crit, "/tmp/img.bin", false),
                Err(TransportError::CriticalPartitionBlocked(_))
            ));
            let reviewed = CommandSpec::fastboot_flash_image(None, crit, "/tmp/img.bin", true)
                .expect("explicitly reviewed critical partition should succeed");
            assert_eq!(
                reviewed.action_kind(),
                TransportAction::FastbootFlashPartition
            );
        }

        assert!(matches!(
            CommandSpec::fastboot_set_active(None, "c"),
            Err(TransportError::InvalidArgument(_))
        ));
        let set_a =
            CommandSpec::fastboot_set_active(Some("USB123"), "a").expect("slot a should succeed");
        assert_eq!(set_a.action_kind(), TransportAction::FastbootSetActive);
        assert_eq!(set_a.fastboot_slot_arg(), Some("a"));

        let scout = ProcessTransport::scout_readonly();
        for write_spec in [
            CommandSpec::adb_reboot_bootloader(None).expect("reboot spec"),
            CommandSpec::adb_reboot(None).expect("adb reboot"),
            CommandSpec::adb_sideload(Some("USB123"), "/tmp/lineage.zip").expect("sideload spec"),
            CommandSpec::fastboot_flashing_unlock(Some("USB123")).expect("unlock spec"),
            CommandSpec::fastboot_reboot_recovery(Some("USB123")).expect("fb reboot recovery"),
            CommandSpec::fastboot_reboot_bootloader(None).expect("fb reboot-bl"),
            CommandSpec::fastboot_reboot(None).expect("fb reboot"),
            set_a,
            boot_write,
        ] {
            assert!(matches!(
                scout.execute(&write_spec),
                Err(TransportError::WriteCommandBlocked(_))
            ));
        }
    }

    #[test]
    fn valid_getprop_and_getvar_specs_are_read_only() {
        let prop = CommandSpec::adb_getprop("ro.product.device")
            .expect("valid property key should succeed");
        assert_eq!(prop.program, TransportProgram::Adb);
        assert_eq!(prop.args, vec!["shell", "getprop", "ro.product.device"]);
        assert!(prop.read_only);
        assert!(prop.validate_scout_safe().is_ok());

        let targeted = CommandSpec::adb_getprop_for(Some("192.168.1.20:5555"), "ro.product.model")
            .expect("targeted getprop should succeed");
        assert_eq!(
            targeted.args,
            vec![
                "-s",
                "192.168.1.20:5555",
                "shell",
                "getprop",
                "ro.product.model"
            ]
        );
        assert!(targeted.validate_scout_safe().is_ok());

        let battery = CommandSpec::adb_dumpsys_battery();
        assert_eq!(battery.program, TransportProgram::Adb);
        assert_eq!(battery.args, vec!["shell", "dumpsys", "battery"]);
        assert!(battery.read_only);
        assert!(battery.validate_scout_safe().is_ok());

        let targeted_battery = CommandSpec::adb_dumpsys_battery_for(Some("192.168.1.20:5555"))
            .expect("targeted dumpsys battery should succeed");
        assert_eq!(
            targeted_battery.args,
            vec!["-s", "192.168.1.20:5555", "shell", "dumpsys", "battery"]
        );
        assert!(targeted_battery.validate_scout_safe().is_ok());

        let var = CommandSpec::fastboot_getvar("current-slot")
            .expect("valid fastboot var should succeed");
        assert_eq!(var.program, TransportProgram::Fastboot);
        assert_eq!(var.args, vec!["getvar", "current-slot"]);
        assert!(var.read_only);
        assert!(var.validate_scout_safe().is_ok());
    }

    #[test]
    fn scout_constructors_validate_endpoints_and_pairing_codes() {
        assert_eq!(CommandSpec::adb_devices().args, vec!["devices", "-l"]);
        assert_eq!(CommandSpec::adb_mdns_check().args, vec!["mdns", "check"]);
        assert_eq!(
            CommandSpec::adb_mdns_services().args,
            vec!["mdns", "services"]
        );

        let pair = CommandSpec::adb_pair("192.168.1.42:37123", "654321")
            .expect("valid pair spec should succeed");
        assert!(pair.validate_scout_safe().is_ok());

        let pair_v6 = CommandSpec::adb_pair("[fe80::1]:37123", "Abc123!@")
            .expect("valid IPv6 pair spec should succeed");
        assert!(pair_v6.validate_scout_safe().is_ok());

        let connect = CommandSpec::adb_connect("192.168.1.42:41234")
            .expect("valid connect spec should succeed");
        assert!(connect.validate_scout_safe().is_ok());

        let disc_all = CommandSpec::adb_disconnect(None).expect("disconnect all should succeed");
        assert!(disc_all.validate_scout_safe().is_ok());
        let disc_one = CommandSpec::adb_disconnect(Some("192.168.1.42:41234"))
            .expect("disconnect endpoint should succeed");
        assert!(disc_one.validate_scout_safe().is_ok());

        for bad_ep in [
            "",
            "-192.168.1.1:5555",
            "192.168.1.1",
            "192.168.1.1:0",
            "192.168.1.1:70000",
            "192.168.1.1:5555;rm",
            "192.168.1.1 :5555",
        ] {
            assert!(matches!(
                CommandSpec::adb_connect(bad_ep),
                Err(TransportError::InvalidArgument(_))
            ));
            assert!(matches!(
                CommandSpec::adb_pair(bad_ep, "654321"),
                Err(TransportError::InvalidArgument(_))
            ));
        }

        let too_long = "a".repeat(65);
        for bad_code in ["", "-123456", "123 456", "123;rm", "123\n456", &too_long] {
            assert!(matches!(
                CommandSpec::adb_pair("192.168.1.42:37123", bad_code),
                Err(TransportError::InvalidArgument(_))
            ));
        }
    }

    #[test]
    fn scout_readonly_transport_blocks_writes_before_spawning() {
        let transport = ProcessTransport::scout_readonly();
        let forbidden = CommandSpec {
            program: TransportProgram::Fastboot,
            args: vec![
                "flash".to_string(),
                "boot".to_string(),
                "boot.img".to_string(),
            ],
            read_only: false,
        };
        assert!(matches!(
            transport.execute(&forbidden),
            Err(TransportError::WriteCommandBlocked(_))
        ));

        let pull = CommandSpec::adb_pull(None, "/sdcard/DCIM/Camera", "/tmp/out")
            .expect("valid /sdcard/ pull path succeeds");
        assert!(pull.validate_scout_safe().is_err());
        assert!(matches!(
            transport.execute(&pull),
            Err(TransportError::WriteCommandBlocked(_))
        ));

        let push = CommandSpec::adb_push(None, "/tmp/out/photo.jpg", "/sdcard/DCIM/photo.jpg")
            .expect("valid /sdcard/ push path succeeds");
        assert!(!push.read_only);
        assert!(push.validate_scout_safe().is_err());
        assert!(matches!(
            transport.execute(&push),
            Err(TransportError::WriteCommandBlocked(_))
        ));
    }

    #[test]
    fn vault_media_specs_reject_unsafe_paths() {
        assert!(matches!(
            CommandSpec::adb_pull(None, "/data/system/users/0/accounts.db", "/tmp/out"),
            Err(TransportError::InvalidArgument(_))
        ));
        assert!(matches!(
            CommandSpec::adb_pull(None, "/sdcard/../etc/passwd", "/tmp/out"),
            Err(TransportError::InvalidArgument(_))
        ));
        assert!(matches!(
            CommandSpec::adb_push(None, "/tmp/../evil", "/sdcard/DCIM/a.jpg"),
            Err(TransportError::InvalidArgument(_))
        ));
        assert!(matches!(
            CommandSpec::adb_pull(None, "/sdcard/DCIM/a.jpg", "C:\\tmp\\evil;rm"),
            Err(TransportError::InvalidArgument(_))
        ));
        assert!(matches!(
            CommandSpec::fastboot_flash_image(None, "boot", "C:\\tmp\\..\\evil.img", false),
            Err(TransportError::InvalidArgument(_))
        ));

        let win_flash = CommandSpec::fastboot_flash_image(
            None,
            "boot",
            r"C:\Users\O'Connor & Co\AppData\Local\Temp\rom..v1 (test)\boot.img",
            false,
        )
        .expect("Windows backslash, apostrophe, ampersand, and double-dot filename should succeed");
        assert_eq!(
            win_flash.fastboot_flash_args(),
            Some((
                None,
                "boot",
                r"C:\Users\O'Connor & Co\AppData\Local\Temp\rom..v1 (test)\boot.img"
            ))
        );
    }

    #[test]
    fn invalid_identifiers_are_rejected() {
        for bad in [
            "",
            "-rf",
            " ro.product.model",
            "ro.product.model ",
            "ro.product;rm",
            "ro/product",
            "var$PATH",
        ] {
            assert!(matches!(
                CommandSpec::adb_getprop(bad),
                Err(TransportError::InvalidArgument(_))
            ));
            assert!(matches!(
                CommandSpec::fastboot_getvar(bad),
                Err(TransportError::InvalidArgument(_))
            ));
        }
    }

    #[test]
    fn motorola_oem_unlock_specs_validate_keys_and_block_scout_mode() {
        let get_data = CommandSpec::fastboot_oem_get_unlock_data(Some("MOTOUSB01"))
            .expect("valid target get_unlock_data succeeds");
        assert!(get_data.read_only);
        assert_eq!(
            get_data.action_kind(),
            TransportAction::FastbootOemGetUnlockData
        );
        assert!(matches!(
            get_data.validate_scout_safe(),
            Err(TransportError::WriteCommandBlocked(_))
        ));

        let oem_unlock =
            CommandSpec::fastboot_oem_unlock(Some("MOTOUSB01"), "MOTO99SIMKEY12345678")
                .expect("valid 20-char uppercase alphanumeric unlock key succeeds");
        assert!(!oem_unlock.read_only);
        assert_eq!(oem_unlock.action_kind(), TransportAction::FastbootOemUnlock);
        assert!(matches!(
            oem_unlock.validate_scout_safe(),
            Err(TransportError::WriteCommandBlocked(_))
        ));

        let scout = ProcessTransport::scout_readonly();
        let get_data_err = scout
            .execute(&get_data)
            .expect_err("scout must block oem get_unlock_data");
        assert!(matches!(
            get_data_err,
            TransportError::WriteCommandBlocked(_)
        ));
        assert!(
            !get_data_err.to_string().contains("MOTOUSB01"),
            "WriteCommandBlocked must not leak device target/args"
        );
        let unlock_err = scout
            .execute(&oem_unlock)
            .expect_err("scout must block oem unlock");
        assert!(matches!(unlock_err, TransportError::WriteCommandBlocked(_)));
        assert!(
            !unlock_err.to_string().contains("MOTO99SIMKEY12345678"),
            "WriteCommandBlocked must not leak unlock key"
        );
        assert!(
            !format!("{oem_unlock:?}").contains("MOTO99SIMKEY12345678"),
            "Debug formatting of CommandSpec must redact unlock key"
        );
        let pair_spec =
            CommandSpec::adb_pair("192.168.1.42:37123", "987654").expect("valid pair spec");
        assert!(
            !format!("{pair_spec:?}").contains("987654"),
            "Debug formatting of CommandSpec must redact pairing passcode"
        );

        let too_long = "A".repeat(33);
        for bad_key in [
            "",
            "SHORTKEY123",
            "-MOTO99SIMKEY123456",
            "lowercasekey12345",
            "MOTO 99SIMKEY1234",
            "MOTO;99SIMKEY1234",
            &too_long,
        ] {
            assert!(
                matches!(
                    CommandSpec::fastboot_oem_unlock(None, bad_key),
                    Err(TransportError::InvalidArgument(_))
                ),
                "malformed unlock key '{bad_key}' must be rejected"
            );
        }
    }

    #[test]
    fn resolve_executable_refuses_relative_cwd_and_symlinks() {
        use super::{platform_executable_name, resolve_executable_with_env, TransportProgram};
        use std::ffi::OsString;
        use std::fs::{self, OpenOptions};
        use std::io::Write;

        let root =
            std::env::temp_dir().join(format!("rompilot-transport-resolve-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let cwd_dir = root.join("cwd");
        let managed_dir = root.join("managed");
        let fallback_dir = root.join("system_bin");
        fs::create_dir_all(&cwd_dir).expect("create cwd dir");
        fs::create_dir_all(&managed_dir).expect("create managed dir");
        fs::create_dir_all(&fallback_dir).expect("create fallback dir");

        let adb_name = platform_executable_name(TransportProgram::Adb);
        let write_fake_bin = |dir: &std::path::Path| {
            let path = dir.join(adb_name);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .expect("create fake binary");
            file.write_all(b"#!/bin/sh\nexit 0\n")
                .expect("write fake binary");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
                    .expect("chmod fake binary");
            }
            path
        };

        // Put a decoy adb executable directly in CWD.
        let _cwd_decoy = write_fake_bin(&cwd_dir);

        // 1. Relative managed_dir is strictly refused.
        assert!(matches!(
            ProcessTransport::scout_readonly_with_dir("relative/platform-tools")
                .execute(&CommandSpec::adb_devices()),
            Err(TransportError::SpawnFailed(_))
        ));

        // 2. PATH pointing only to `.` or CWD refuses CWD decoy.
        let path_only_cwd = std::env::join_paths([std::path::Path::new("."), cwd_dir.as_path()])
            .expect("join PATH");
        assert!(matches!(
            resolve_executable_with_env(
                TransportProgram::Adb,
                None,
                Some(path_only_cwd.as_os_str()),
                Some(cwd_dir.as_path()),
            ),
            Err(TransportError::SpawnFailed(_))
        ));

        // 3. Managed dir equal to CWD is refused even if binary is executable.
        assert!(matches!(
            resolve_executable_with_env(
                TransportProgram::Adb,
                Some(cwd_dir.as_path()),
                None,
                Some(cwd_dir.as_path()),
            ),
            Err(TransportError::SpawnFailed(_))
        ));

        // 4. Relative PATH entry is skipped while legitimate absolute non-CWD dir succeeds.
        let expected_fallback =
            fs::canonicalize(write_fake_bin(&fallback_dir)).expect("canonical fallback");
        let path_mixed: OsString = std::env::join_paths([
            std::path::Path::new("relative_tools"),
            cwd_dir.as_path(),
            fallback_dir.as_path(),
        ])
        .expect("join mixed PATH");
        let resolved_fallback = resolve_executable_with_env(
            TransportProgram::Adb,
            None,
            Some(path_mixed.as_os_str()),
            Some(cwd_dir.as_path()),
        )
        .expect("fallback absolute dir resolves");
        assert_eq!(resolved_fallback, expected_fallback);
        assert!(resolved_fallback.is_absolute());

        // 5. Explicit managed_dir resolves strictly to canonical managed binary and refuses symlinks.
        let expected_managed =
            fs::canonicalize(write_fake_bin(&managed_dir)).expect("canonical managed");
        let resolved_managed = resolve_executable_with_env(
            TransportProgram::Adb,
            Some(managed_dir.as_path()),
            None,
            Some(cwd_dir.as_path()),
        )
        .expect("managed dir resolves");
        assert_eq!(resolved_managed, expected_managed);

        #[cfg(unix)]
        {
            let fastboot_link = managed_dir.join("fastboot");
            std::os::unix::fs::symlink(&expected_managed, &fastboot_link)
                .expect("create test symlink");
            assert!(matches!(
                resolve_executable_with_env(
                    TransportProgram::Fastboot,
                    Some(managed_dir.as_path()),
                    None,
                    Some(cwd_dir.as_path()),
                ),
                Err(TransportError::SpawnFailed(_))
            ));
        }

        let _ = fs::remove_dir_all(&root);
    }
}
