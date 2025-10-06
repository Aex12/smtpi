use nom::branch::alt;
use nom::bytes::complete::{is_not, tag, tag_no_case, take_while1};
use nom::character::{is_alphanumeric, is_digit};
use nom::combinator::{map, map_res, value};
use nom::sequence::{pair, preceded, separated_pair, terminated};
use nom::{IResult, Parser};

use std::str::{self, from_utf8};

use thiserror::Error;

// Smtp commands sent by the client
#[derive(Debug, Clone)]
pub enum ClientCmd {
    Ehlo {
        domain: String,
    },
    Helo {
        domain: String,
    },
    Mail {
        reverse_path: String,
        is8bit: bool,
        size: Option<usize>,
    },
    Rcpt {
        forward_path: String,
    },
    Data,
    Rset,
    Noop,
    StartTls,
    Quit,
    Vrfy,
    AuthLogin {
        username: String,
    },
    AuthPlain {
        authorization_id: String,
        authentication_id: String,
        password: String,
    },
    AuthLoginEmpty,
    AuthPlainEmpty,
}

#[derive(Error, Debug)]
pub enum ParseError {
    #[error("Failed to parse client command")]
    MissingParameter,
    #[error("Syntax error in client command")]
    SyntaxError,
}

pub struct Credentials {
    pub authorization_id: String,
    pub authentication_id: String,
    pub password: String,
}

//----- Parser -----------------------------------------------------------------

// Parse a line from the client
pub fn parse(line: &[u8]) -> Result<ClientCmd, ParseError> {
    command(line).map(|r| r.1).map_err(|e| match e {
        nom::Err::Incomplete(_) => ParseError::MissingParameter,
        nom::Err::Error(_) => ParseError::SyntaxError,
        nom::Err::Failure(_) => ParseError::SyntaxError,
    })
}

// Parse an authentication response from the client
pub fn parse_auth_response(line: &[u8]) -> Result<&[u8], ParseError> {
    auth_response(line)
        .map(|r| r.1)
        .map_err(|_| ParseError::SyntaxError)
}

fn command(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    terminated(
        alt((
            helo, ehlo, mail, rcpt, data, rset, quit, vrfy, noop, starttls, auth,
        )),
        tag(b"\r\n"),
    )(buf)
}

fn hello_domain(buf: &[u8]) -> IResult<&[u8], &str> {
    map_res(is_not(b" \t\r\n" as &[u8]), str::from_utf8)(buf)
}

fn helo(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    let parse_domain = preceded(cmd(b"helo"), hello_domain);
    map(parse_domain, |domain| ClientCmd::Helo {
        domain: domain.to_owned(),
    })(buf)
}

fn ehlo(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    let parse_domain = preceded(cmd(b"ehlo"), hello_domain);
    map(parse_domain, |domain| ClientCmd::Ehlo {
        domain: domain.to_owned(),
    })(buf)
}

fn mail_path(buf: &[u8]) -> IResult<&[u8], &str> {
    map_res(is_not(b" <>\t\r\n" as &[u8]), str::from_utf8)(buf)
}

fn take_all(buf: &[u8]) -> IResult<&[u8], &str> {
    map_res(is_not(b"\r\n" as &[u8]), str::from_utf8)(buf)
}

fn body_eq_8bit(buf: &[u8]) -> IResult<&[u8], bool> {
    let preamble = pair(space, tag_no_case(b"body="));
    let is8bit = alt((
        value(true, tag_no_case(b"8bitmime")),
        value(false, tag_no_case(b"7bit")),
    ));
    preceded(preamble, is8bit)(buf)
}

fn message_size(buf: &[u8]) -> IResult<&[u8], usize> {
    let preamble = pair(space, tag_no_case(b"size="));
    preceded(preamble, |i| {
        map_res(take_while1(is_digit), |s| match from_utf8(s) {
            Ok(s) => str::parse(s).map_err(|_| ()),
            Err(_) => Err(()),
        })
        .parse(i)
    })(buf)
}

fn body_eq_8bit_and_message_size(buf: &[u8]) -> IResult<&[u8], (bool, Option<usize>)> {
    alt((
        |i| pair(body_eq_8bit, message_size)(i).map(|(i, (b, s))| (i, (b, Some(s)))),
        |i| pair(message_size, body_eq_8bit)(i).map(|(i, (s, b))| (i, (b, Some(s)))),
        |i| body_eq_8bit(i).map(|(i, b)| (i, (b, None))),
        |i| message_size(i).map(|(i, s)| (i, (false, Some(s)))),
        |i| Ok((i, (false, None))),
    ))(buf)
}

fn mail(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    let preamble = pair(cmd(b"mail"), tag_no_case(b"from:<"));
    let mail_path_parser = preceded(preamble, mail_path);
    let parser = separated_pair(mail_path_parser, tag(b">"), body_eq_8bit_and_message_size);
    map(parser, |(reverse_path, (is8bit, size))| ClientCmd::Mail {
        reverse_path: reverse_path.to_owned(),
        is8bit,
        size,
    })(buf)
}

fn rcpt(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    let preamble = pair(cmd(b"rcpt"), tag_no_case(b"to:<"));
    let mail_path_parser = preceded(preamble, mail_path);
    let parser = terminated(mail_path_parser, tag(b">"));
    map(parser, |path| ClientCmd::Rcpt {
        forward_path: path.to_owned(),
    })(buf)
}

fn data(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    value(ClientCmd::Data, tag_no_case(b"data"))(buf)
}

fn rset(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    value(ClientCmd::Rset, tag_no_case(b"rset"))(buf)
}

fn quit(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    value(ClientCmd::Quit, tag_no_case(b"quit"))(buf)
}

fn vrfy(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    let preamble = preceded(cmd(b"vrfy"), take_all);
    value(ClientCmd::Vrfy, preamble)(buf)
}

fn noop(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    value(ClientCmd::Noop, tag_no_case(b"noop"))(buf)
}

fn starttls(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    value(ClientCmd::StartTls, tag_no_case(b"starttls"))(buf)
}

fn is_base64(chr: u8) -> bool {
    is_alphanumeric(chr) || (chr == b'+') || (chr == b'/' || chr == b'=')
}

fn auth_initial(buf: &[u8]) -> IResult<&[u8], &[u8]> {
    preceded(space, take_while1(is_base64))(buf)
}

fn auth_response(buf: &[u8]) -> IResult<&[u8], &[u8]> {
    terminated(take_while1(is_base64), tag("\r\n"))(buf)
}

fn empty(buf: &[u8]) -> IResult<&[u8], &[u8]> {
    Ok((buf, b"" as &[u8]))
}

fn auth_plain(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    let parser = preceded(tag_no_case(b"plain"), alt((auth_initial, empty)));
    map(parser, sasl_plain_cmd)(buf)
}

fn auth_login(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    let parser = preceded(tag_no_case(b"login"), alt((auth_initial, empty)));
    map(parser, sasl_login_cmd)(buf)
}

fn auth(buf: &[u8]) -> IResult<&[u8], ClientCmd> {
    preceded(cmd(b"auth"), alt((auth_plain, auth_login)))(buf)
}

//---- Helper functions ---------------------------------------------------------

type CmdResult<'a> = IResult<&'a [u8], (&'a [u8], &'a [u8])>;

// Return a parser to match the given command
fn cmd(cmd_tag: &[u8]) -> impl Fn(&[u8]) -> CmdResult + '_ {
    move |buf: &[u8]| pair(tag_no_case(cmd_tag), space)(buf)
}

// Match one or more spaces
fn space(buf: &[u8]) -> IResult<&[u8], &[u8]> {
    take_while1(|b| b == b' ')(buf)
}

fn sasl_plain_cmd(param: &[u8]) -> ClientCmd {
    if param.is_empty() {
        ClientCmd::AuthPlainEmpty
    } else {
        let creds = decode_sasl_plain(param);
        ClientCmd::AuthPlain {
            authorization_id: creds.authorization_id,
            authentication_id: creds.authentication_id,
            password: creds.password,
        }
    }
}

fn sasl_login_cmd(param: &[u8]) -> ClientCmd {
    if param.is_empty() {
        ClientCmd::AuthLoginEmpty
    } else {
        ClientCmd::AuthLogin {
            username: decode_sasl_login(param),
        }
    }
}

// Decodes the base64 encoded plain authentication parameter
pub(crate) fn decode_sasl_plain(param: &[u8]) -> Credentials {
    let decoded = base64::decode(param);
    if let Ok(bytes) = decoded {
        let mut fields = bytes.split(|b| b == &0u8);
        let authorization_id = next_string(&mut fields);
        let authentication_id = next_string(&mut fields);
        let password = next_string(&mut fields);
        Credentials {
            authorization_id,
            authentication_id,
            password,
        }
    } else {
        Credentials {
            authorization_id: String::default(),
            authentication_id: String::default(),
            password: String::default(),
        }
    }
}

// Decodes base64 encoded login authentication parameters (in login auth, username and password are
// sent in separate lines)
pub(crate) fn decode_sasl_login(param: &[u8]) -> String {
    let decoded = base64::decode(param).unwrap_or_default();
    String::from_utf8(decoded).unwrap_or_default()
}

fn next_string(it: &mut dyn Iterator<Item = &[u8]>) -> String {
    it.next()
        .map(|s| str::from_utf8(s).unwrap_or_default())
        .unwrap_or_default()
        .to_owned()
}

//---- Tests --------------------------------------------------------------------

mod tests {
    #[allow(unused_imports)]
    use super::*;

    #[test]
    fn auth_initial_plain() {
        let res = parse(b"auth plain dGVzdAB0ZXN0ADEyMzQ=\r\n");
        match res {
            Ok(ClientCmd::AuthPlain {
                authorization_id,
                authentication_id,
                password,
            }) => {
                assert_eq!(authorization_id, "test");
                assert_eq!(authentication_id, "test");
                assert_eq!(password, "1234");
            }
            _ => panic!("Auth plain with initial response incorrectly parsed"),
        };
    }

    #[test]
    fn auth_initial_login() {
        let res = parse(b"auth login ZHVtbXk=\r\n");
        match res {
            Ok(ClientCmd::AuthLogin { username }) => {
                assert_eq!(username, "dummy");
            }
            _ => panic!("Auth login with initial response incorrectly parsed"),
        };
    }

    #[test]
    fn auth_empty_plain() {
        let res = parse(b"auth plain\r\n");
        match res {
            Ok(ClientCmd::AuthPlainEmpty) => {}
            _ => panic!("Auth plain without initial response incorrectly parsed"),
        };
    }

    #[test]
    fn auth_empty_login() {
        let res = parse(b"auth login\r\n");
        match res {
            Ok(ClientCmd::AuthLoginEmpty) => {}
            _ => panic!("Auth login without initial response incorrectly parsed"),
        };
    }
}
