use super::{RangeOptions, RangeRequest, WatchCreateRequest, WatchFilters};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Serialize, Deserialize)]
enum Flag<T> {
    Off,
    On,
    Extended(bool, T),
}

impl<T: Default + PartialEq> Flag<T> {
    fn new(flag: bool, options: T) -> Self {
        if options != T::default() {
            Self::Extended(flag, options)
        } else if flag {
            Self::On
        } else {
            Self::Off
        }
    }

    fn into_parts(self) -> (bool, T) {
        match self {
            Self::Off => (false, T::default()),
            Self::On => (true, T::default()),
            Self::Extended(flag, options) => (flag, options),
        }
    }
}

impl Serialize for RangeRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (
            &self.key,
            &self.range_end,
            self.limit,
            self.revision,
            self.serializable,
            self.keys_only,
            Flag::new(self.count_only, self.options),
        )
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RangeRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let (key, range_end, limit, revision, serializable, keys_only, projection) =
            <(_, _, _, _, _, _, Flag<RangeOptions>)>::deserialize(deserializer)?;
        let (count_only, options) = projection.into_parts();
        Ok(Self {
            key,
            range_end,
            limit,
            revision,
            serializable,
            keys_only,
            count_only,
            options,
        })
    }
}

impl Serialize for WatchCreateRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (
            &self.key,
            &self.range_end,
            self.start_revision,
            self.progress_notify,
            Flag::new(self.prev_kv, self.filters),
            self.watch_id,
        )
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for WatchCreateRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let (key, range_end, start_revision, progress_notify, projection, watch_id) =
            <(_, _, _, _, Flag<WatchFilters>, _)>::deserialize(deserializer)?;
        let (prev_kv, filters) = projection.into_parts();
        Ok(Self {
            key,
            range_end,
            start_revision,
            progress_notify,
            filters,
            prev_kv,
            watch_id,
        })
    }
}
