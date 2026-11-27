//! Filesystem artifacts: Prefetch, BAM, UserAssist, AmCache and device paths.

pub mod amcache;
pub mod bam;
pub mod devices;
pub mod prefetch;
pub mod registry;
pub mod user_assist;

pub use amcache::{parse_amcache_values, AmCacheHit, AmCacheReader};
pub use bam::{parse_bam_value, BamEntry, BamReader};
pub use devices::DeviceMap;
pub use prefetch::{
    parse_prefetch, parse_prefetch_with, parse_scca, Decompressor, NativeDecompressor,
    PassthroughDecompressor, PrefetchInfo, VolumeInfo, MAX_UNCOMPRESSED,
};
pub use registry::{read_file, HiveSnapshot, RegValue};
pub use user_assist::{parse_user_assist_value, rot13, UserAssistEntry, UserAssistReader};
