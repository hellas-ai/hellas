#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FetchRoute {
    pub service: String,
    pub method: String,
}

impl FetchRoute {
    pub fn new(service: impl Into<String>, method: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            method: method.into(),
        }
    }
}
