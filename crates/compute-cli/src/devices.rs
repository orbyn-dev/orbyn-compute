//! `orbyn-compute devices …`: list devices, show this device's approval state, approve or deny.

use std::error::Error;
use std::io::{IsTerminal as _, Write as _};
use std::path::Path;
use std::time::{Duration, Instant};

use compute_node::approval::{
    AccountDevicesView, ApproverView, DevicePhase, DeviceStatusView, accept_device_approval,
    cancel_device_approval, confirm_device_approval, deny_device, device_approval_status,
    list_account_devices, poll_device_approval, reject_device_approval, start_device_approval,
};

use crate::cli::{DeviceApproveArgs, DeviceStatusArgs};

/// How often an approval is checked while waiting.
const POLL: Duration = Duration::from_secs(2);
/// An approval lasts ten minutes on the server.
const APPROVAL_WINDOW: Duration = Duration::from_secs(10 * 60);

type CliResult<T> = Result<T, Box<dyn Error>>;

fn print_json<T: serde::Serialize>(value: &T) -> CliResult<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Asks a yes/no question on the terminal. `None` when stdin is not a terminal.
fn ask(question: &str) -> CliResult<Option<bool>> {
    if !std::io::stdin().is_terminal() {
        return Ok(None);
    }
    eprint!("{question} [y/N] ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(Some(matches!(
        line.trim(),
        "y" | "Y" | "yes" | "YES" | "Yes"
    )))
}

/// Shows a code as `123 456` for reading aloud.
fn spaced(code: &str) -> String {
    if code.len() == 6 {
        format!("{} {}", &code[..3], &code[3..])
    } else {
        code.to_owned()
    }
}

pub fn format_devices_human(view: &AccountDevicesView) -> String {
    if view.devices.is_empty() {
        return "no devices on this account".into();
    }
    let mut out = format!(
        "{:<36}  {:<20}  {:<8}  {:<8}  {}\n",
        "ID", "NAME", "APP", "STATE", "VERIFIED"
    );
    for d in &view.devices {
        let verified = if d.current {
            "this device"
        } else if d.verified {
            "yes"
        } else {
            "no"
        };
        out.push_str(&format!(
            "{:<36}  {:<20}  {:<8}  {:<8}  {}\n",
            d.id,
            d.name.chars().take(20).collect::<String>(),
            d.app.as_deref().unwrap_or("-"),
            d.state,
            verified
        ));
    }
    if view.this_device_trusted
        && view
            .devices
            .iter()
            .any(|d| d.state == "trusted" && d.can_approve && !d.current)
    {
        out.push_str("Pair an enrolled device for encrypted data with `orbyn-compute devices approve <ID>`. Compare six digits on both devices. Pairing alone does not verify key receipt.\n");
    }
    if view.devices.iter().any(|d| d.state == "pending") {
        if view.this_device_trusted
            && view
                .devices
                .iter()
                .any(|d| d.state == "pending" && d.can_approve)
        {
            out.push_str("approve a pending device with `orbyn-compute devices approve <ID>`");
        } else if !view.this_device_trusted {
            out.push_str("this device is pending; run `orbyn-compute devices status`");
        }
    }
    out.trim_end().to_owned()
}

pub fn format_status_human(status: &DeviceStatusView) -> String {
    let code = status.sas.as_deref().map(spaced).unwrap_or_default();
    match status.phase {
        DevicePhase::Trusted => format!("this device ({}) is trusted", status.device_id),
        DevicePhase::NoRequest => {
            let mut help = vec!["this device is waiting for approval".to_owned()];
            if status.actions.email_code {
                help.push("Use an 8-digit email code in Settings → Account.".into());
            }
            if status.actions.email_link {
                help.push("Request a link to Devices in Settings → Account.".into());
            }
            if status.actions.signed_pairing {
                help.push(format!(
                    "On a trusted device run `orbyn-compute devices approve {}`",
                    status.device_id
                ));
            }
            if help.len() == 1 {
                help.push(
                    "No supported device action. Check your Engine version and retry.".into(),
                );
            }
            help.join("\n")
        }
        DevicePhase::Waiting => "waiting for the trusted device to show its code".into(),
        DevicePhase::Compare => {
            format!("code: {code}\ncheck the trusted device shows the same code and confirm there")
        }
        DevicePhase::Confirm => format!("code: {code}\nthe trusted device confirmed this code"),
    }
}

pub async fn list(config_dir: &Path, json: bool) -> CliResult<()> {
    let view = list_account_devices(config_dir).await?;
    if json {
        print_json(&view)
    } else {
        println!("{}", format_devices_human(&view));
        Ok(())
    }
}

/// Resolves non-interactive `--yes --sas` confirmation before prompting on a TTY.
/// Returns `Ok(Some(true))` on match, `Ok(Some(false))` on mismatch (caller cancels), `Ok(None)` when
/// interactive, or `Err` when `--yes` is used without `--sas`.
fn check_non_interactive_sas(
    typed: Option<&str>,
    yes: bool,
    code: &str,
    prompt_hint: &str,
) -> CliResult<Option<bool>> {
    if !yes {
        return Ok(None);
    }
    let Some(given) = typed else {
        return Err(prompt_hint.into());
    };
    Ok(Some(given == code))
}

pub async fn status(config_dir: &Path, json: bool, args: DeviceStatusArgs) -> CliResult<()> {
    let started = Instant::now();
    let mut shown: Option<String> = None;
    let mut status = device_approval_status(config_dir).await?;
    while args.wait
        && status.actions.signed_pairing
        && !matches!(status.phase, DevicePhase::Trusted | DevicePhase::Confirm)
        && started.elapsed() < APPROVAL_WINDOW
    {
        if !json && status.sas != shown {
            eprintln!("{}", format_status_human(&status));
            shown.clone_from(&status.sas);
        }
        tokio::time::sleep(POLL).await;
        status = device_approval_status(config_dir).await?;
    }
    if status.phase == DevicePhase::Confirm {
        let code = status.sas.clone().unwrap_or_default();
        let hint =
            "confirm in a terminal, or pass --sas <CODE> --yes with the trusted device's code";
        match check_non_interactive_sas(args.sas.as_deref(), args.yes, &code, hint)? {
            Some(true) => status = accept_device_approval(config_dir, args.sas.as_deref()).await?,
            Some(false) => {
                reject_device_approval(config_dir).await?;
                return Err("the codes differ; the approval was cancelled".into());
            }
            None => {
                if !json {
                    eprintln!("{}", format_status_human(&status));
                }
                match ask(&format!("Does the trusted device show {}?", spaced(&code)))? {
                    Some(true) => status = accept_device_approval(config_dir, Some(&code)).await?,
                    Some(false) => {
                        reject_device_approval(config_dir).await?;
                        return Err("the codes differ; the approval was cancelled".into());
                    }
                    None => return Err(hint.into()),
                }
            }
        }
    }
    if json {
        print_json(&status)
    } else {
        println!("{}", format_status_human(&status));
        Ok(())
    }
}

fn approver_human(view: &ApproverView) -> String {
    format!(
        "code: {}\n{} fingerprint: {}",
        view.sas.as_deref().map(spaced).unwrap_or_default(),
        view.device_name,
        view.fingerprint.as_deref().unwrap_or("-")
    )
}

pub async fn approve(config_dir: &Path, json: bool, args: DeviceApproveArgs) -> CliResult<()> {
    let mut approver = start_device_approval(config_dir, &args.id).await?;
    eprintln!(
        "approving {} ({}); on it run `orbyn-compute devices status --wait` or open Settings → Account",
        approver.device_name(),
        approver.device_id()
    );
    let started = Instant::now();
    let view = loop {
        match poll_device_approval(config_dir, &mut approver).await {
            Ok(view) if view.sas.is_some() => break view,
            Ok(_) if started.elapsed() >= APPROVAL_WINDOW => {
                let _ = cancel_device_approval(config_dir, &approver).await;
                return Err("the new device did not join in time".into());
            }
            Ok(_) => tokio::time::sleep(POLL).await,
            Err(error) => return Err(error.into()),
        }
    };
    let code = view.sas.clone().unwrap_or_default();
    eprintln!("{}", approver_human(&view));
    let hint = "confirm in a terminal, or pass --sas <CODE> --yes with the new device's code";
    let matched = match check_non_interactive_sas(args.sas.as_deref(), args.yes, &code, hint)? {
        Some(ans) => ans,
        None if args.sas.as_deref().is_some_and(|typed| typed != code) => false,
        None => match ask(&format!(
            "Does {} show {}?",
            approver.device_name(),
            spaced(&code)
        ))? {
            Some(answer) => answer,
            None => {
                let _ = cancel_device_approval(config_dir, &approver).await;
                return Err(hint.into());
            }
        },
    };
    if !matched {
        cancel_device_approval(config_dir, &approver).await?;
        return Err("the codes differ; the approval was cancelled".into());
    }
    let device_id = approver.device_id().to_owned();
    confirm_device_approval(config_dir, approver).await?;
    let message = format!("signed for {device_id}; confirm the code on the other device to finish");
    if json {
        print_json(
            &serde_json::json!({ "signed": true, "awaiting_peer_confirmation": true, "device_id": device_id }),
        )
    } else {
        println!("{message}");
        Ok(())
    }
}

pub async fn deny(config_dir: &Path, json: bool, device_id: &str) -> CliResult<()> {
    deny_device(config_dir, device_id).await?;
    if json {
        print_json(&serde_json::json!({ "denied": true, "device_id": device_id }))
    } else {
        println!("denied {device_id}");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use compute_node::approval::AccountDeviceView;

    fn status(phase: DevicePhase, sas: Option<&str>) -> DeviceStatusView {
        DeviceStatusView {
            actions: compute_node::approval::wire::DeviceActions {
                email_code: true,
                email_link: true,
                signed_pairing: true,
            },
            device_id: "dev-1".into(),
            device_name: "box".into(),
            state: "pending".into(),
            phase,
            sas: sas.map(str::to_owned),
            approver_id: None,
            expires_at: None,
        }
    }

    #[test]
    fn status_text_shows_the_code_only_when_both_sides_have_it() {
        let mut unsupported = status(DevicePhase::NoRequest, None);
        unsupported.actions = Default::default();
        assert!(format_status_human(&unsupported).contains("No supported device action"));
        assert!(!format_status_human(&unsupported).contains("devices approve"));
        let no_req = format_status_human(&status(DevicePhase::NoRequest, None));
        assert!(no_req.contains("devices approve dev-1"));
        assert!(no_req.contains("8-digit email code"));
        assert!(no_req.contains("Settings → Account"));
        assert!(!format_status_human(&status(DevicePhase::Waiting, None)).contains("code:"));
        assert!(
            format_status_human(&status(DevicePhase::Compare, Some("012345"))).contains("012 345")
        );
        assert!(format_status_human(&status(DevicePhase::Trusted, None)).contains("trusted"));
    }

    #[test]
    fn the_device_table_marks_this_device_and_points_to_approve() {
        let row = |id: &str, state: &str, current: bool| AccountDeviceView {
            id: id.into(),
            name: "n".into(),
            platform: "linux".into(),
            app: Some("compute".into()),
            state: state.into(),
            verified: current,
            can_approve: !current,
            current,
            created_at: String::new(),
        };
        let view = AccountDevicesView {
            this_device_trusted: true,
            devices: vec![row("a", "trusted", true), row("b", "pending", false)],
        };
        let enrolled = AccountDevicesView {
            this_device_trusted: true,
            devices: vec![row("a", "trusted", true), row("b", "trusted", false)],
        };
        assert!(format_devices_human(&enrolled).contains("Pair an enrolled device"));
        let text = format_devices_human(&view);
        assert!(text.contains("this device"));
        assert!(text.contains("devices approve <ID>"));
    }

    #[test]
    fn non_interactive_yes_requires_and_matches_sas_code() {
        let hint = "pass --sas";
        assert!(check_non_interactive_sas(None, true, "482913", hint).is_err());
        assert_eq!(
            check_non_interactive_sas(Some("000000"), true, "482913", hint).expect("mismatch"),
            Some(false)
        );
        assert_eq!(
            check_non_interactive_sas(Some("bad"), true, "482913", hint).expect("bad"),
            Some(false)
        );
        assert_eq!(
            check_non_interactive_sas(Some("482913"), true, "482913", hint).expect("match"),
            Some(true)
        );
        assert_eq!(
            check_non_interactive_sas(None, false, "482913", hint).expect("interactive"),
            None
        );
    }
}
