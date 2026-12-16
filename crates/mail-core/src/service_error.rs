use std::io;

use thiserror::Error;

use crate::ServerConfig;
use crate::credentials::CredentialError;

/// Error details are safe to log. Raw authentication or server responses are omitted.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ServiceError {
    #[error(transparent)]
    Credential(#[from] CredentialError),
    #[error("未保存服务凭据")]
    MissingCredential,
    #[error("需要重新授权邮箱账号")]
    ReauthorizationRequired,
    #[error("请配置邮箱服务商的 OAuth2 Client ID")]
    OAuthConfiguration,
    #[error("无效的服务器、端口、用户名或超时配置")]
    InvalidServer,
    #[error("凭据格式无效")]
    InvalidCredential,
    #[error("邮箱认证失败或服务器不支持所选认证方式")]
    Authentication,
    #[error("网络操作超时")]
    Timeout,
    #[error("网络连接失败（{0:?}）")]
    Network(io::ErrorKind),
    #[error("TLS 握手或加密升级失败")]
    Tls,
    #[error("服务器返回异常协议响应")]
    Protocol,
    #[error("邮箱服务器拒绝命令")]
    Rejected,
    #[error("邮件服务器拒绝请求（SMTP {0}）")]
    SmtpRejected(u16),
    #[error("SMTP 投递结果未知。请先确认是否送达")]
    DeliveryUnknown,
    #[error("无效的邮件内容或地址")]
    InvalidMessage,
    #[error("附件数量或总大小超过限制")]
    AttachmentLimit,
    #[error("附件不可读取或大小已变化，请重新添加")]
    AttachmentChanged,
    #[error("无法写入附件临时文件，请检查保存位置和可用空间")]
    AttachmentWrite,
    #[error("邮件原文超过客户端的 64 MiB 读取上限")]
    MessageTooLarge,
    #[error("找不到指定 UID 的邮件")]
    MessageNotFound,
    #[error("无效的邮箱文件夹或 UID")]
    InvalidMailbox,
    #[error("IMAP 文件夹的 UIDVALIDITY 已变化")]
    MailboxChanged,
    #[error("服务器不支持按 UID 安全删除")]
    SafeDeleteUnavailable,
    #[error("服务器没有可用的已发送文件夹")]
    SentFolderUnavailable,
    #[error("服务器没有可用的归档文件夹")]
    ArchiveFolderUnavailable,
    #[error("后台 Worker 无法启动或已退出")]
    WorkerUnavailable,
}

pub(crate) fn validate_server(
    server: &ServerConfig,
    timeout: std::time::Duration,
) -> Result<(), ServiceError> {
    if server.host.is_empty()
        || server
            .host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        || server.port == 0
        || server.username.trim().is_empty()
        || server.username.chars().any(char::is_control)
        || timeout.is_zero()
    {
        return Err(ServiceError::InvalidServer);
    }
    Ok(())
}

pub(crate) fn network_error(error: &io::Error) -> ServiceError {
    match error.kind() {
        io::ErrorKind::TimedOut => ServiceError::Timeout,
        kind => ServiceError::Network(kind),
    }
}
