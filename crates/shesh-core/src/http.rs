use thiserror::Error;

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

impl HttpHeader {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        HttpHeader {
            name: name.into(),
            value: value.into(),
        }
    }
}

fn find_header<'a>(headers: &'a [HttpHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<HttpHeader>,
    pub body: Option<Vec<u8>>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        find_header(&self.headers, name)
    }
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<HttpHeader>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        find_header(&self.headers, name)
    }
}

#[cfg_attr(feature = "ffi", derive(uniffi::Error))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HttpError {
    #[error("cancelled")]
    Cancelled,
    #[error("unreachable")]
    Unreachable,
}

#[cfg_attr(feature = "ffi", uniffi::export(with_foreign))]
pub trait Http: Send + Sync {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError>;
}

#[cfg(feature = "ffi")]
impl From<uniffi::UnexpectedUniFFICallbackError> for HttpError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        HttpError::Unreachable
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::sync::Mutex;

    use super::{Http, HttpError, HttpRequest, HttpResponse};

    type Answer = Box<dyn Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send + Sync>;

    pub(crate) struct FakeHttp {
        answer: Answer,
        sent: Mutex<Vec<HttpRequest>>,
    }

    impl FakeHttp {
        pub(crate) fn answering(
            answer: impl Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send + Sync + 'static,
        ) -> Self {
            FakeHttp {
                answer: Box::new(answer),
                sent: Mutex::new(Vec::new()),
            }
        }

        pub(crate) fn sent(&self) -> Vec<HttpRequest> {
            self.sent.lock().unwrap().clone()
        }
    }

    impl Http for FakeHttp {
        fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
            let answer = (self.answer)(&request);
            self.sent.lock().unwrap().push(request);
            answer
        }
    }

    pub(crate) fn plain(status: u16, body: &str) -> HttpResponse {
        HttpResponse {
            status,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_header_is_found_in_any_case() {
        let response = HttpResponse {
            status: 200,
            headers: vec![HttpHeader::new("x-shesh-TRANSPORT", "sealed-v1")],
            body: Vec::new(),
        };
        assert_eq!(response.header("X-Shesh-Transport"), Some("sealed-v1"));
        assert_eq!(response.header("x-shesh-transport"), Some("sealed-v1"));
        assert_eq!(response.header("X-Shesh-Content"), None);
    }
}
