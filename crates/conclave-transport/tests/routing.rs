#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt as _, StreamExt as _};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

use conclave_transport::chunks::DEFAULT_RELAY_MAX_MESSAGE_BYTES;
use conclave_transport::discovery::nip11_url;
use conclave_transport::tor::{
    DEFAULT_TOR_PROXY_URL, RoutePolicy, SOCKS5_AUTH_USERNAME, TOR_BROWSER_PROXY_URL, TorDialer,
    TorMode, TransportStatus,
};
use conclave_transport::traits::TransportError;

// Test root CA and leaf certificate (CA:FALSE, SAN DNS:relay.conclave.test).
const TEST_CA_DER: &[u8] = &[48, 130, 3, 8, 48, 130, 1, 240, 160, 3, 2, 1, 2, 2, 20, 77, 197, 82, 187, 205, 99, 115, 34, 10, 22, 29, 33, 241, 164, 205, 139, 168, 169, 62, 107, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 11, 5, 0, 48, 27, 49, 25, 48, 23, 6, 3, 85, 4, 3, 12, 16, 67, 111, 110, 99, 108, 97, 118, 101, 32, 84, 101, 115, 116, 32, 67, 65, 48, 32, 23, 13, 50, 54, 49, 50, 49, 53, 49, 55, 49, 51, 52, 53, 90, 24, 15, 50, 49, 50, 54, 49, 49, 50, 49, 49, 55, 49, 51, 52, 53, 90, 48, 27, 49, 25, 48, 23, 6, 3, 85, 4, 3, 12, 16, 67, 111, 110, 99, 108, 97, 118, 101, 32, 84, 101, 115, 116, 32, 67, 65, 48, 130, 1, 34, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0, 3, 130, 1, 15, 0, 48, 130, 1, 10, 2, 130, 1, 1, 0, 168, 178, 137, 82, 232, 77, 65, 152, 249, 3, 105, 3, 123, 239, 59, 158, 168, 195, 30, 111, 186, 96, 253, 30, 145, 120, 112, 21, 99, 56, 40, 172, 127, 174, 156, 15, 73, 62, 28, 216, 173, 194, 150, 38, 135, 44, 201, 9, 91, 99, 146, 247, 211, 78, 49, 113, 237, 150, 95, 90, 194, 24, 73, 18, 169, 195, 246, 217, 196, 29, 55, 99, 146, 41, 14, 69, 73, 227, 113, 74, 69, 17, 48, 37, 192, 28, 243, 229, 15, 39, 72, 71, 111, 144, 46, 166, 167, 81, 207, 240, 173, 12, 169, 108, 232, 252, 178, 189, 93, 145, 66, 88, 194, 254, 114, 107, 134, 225, 80, 202, 171, 167, 217, 128, 102, 187, 141, 117, 119, 252, 26, 34, 131, 178, 200, 43, 8, 27, 232, 5, 11, 225, 183, 68, 107, 170, 201, 19, 73, 19, 13, 61, 102, 225, 208, 199, 175, 20, 226, 18, 65, 255, 82, 97, 188, 32, 98, 130, 145, 52, 2, 181, 248, 48, 97, 166, 6, 196, 249, 42, 177, 197, 101, 137, 245, 234, 110, 107, 137, 198, 142, 162, 44, 70, 167, 35, 113, 66, 62, 10, 114, 51, 17, 150, 1, 143, 141, 245, 35, 228, 40, 163, 125, 130, 160, 158, 67, 40, 86, 194, 5, 251, 94, 58, 212, 112, 17, 118, 67, 89, 66, 54, 102, 203, 196, 35, 30, 247, 190, 246, 127, 217, 142, 249, 70, 14, 33, 143, 253, 51, 171, 96, 8, 131, 78, 255, 2, 3, 1, 0, 1, 163, 66, 48, 64, 48, 15, 6, 3, 85, 29, 19, 1, 1, 255, 4, 5, 48, 3, 1, 1, 255, 48, 14, 6, 3, 85, 29, 15, 1, 1, 255, 4, 4, 3, 2, 1, 6, 48, 29, 6, 3, 85, 29, 14, 4, 22, 4, 20, 82, 174, 118, 154, 5, 94, 178, 89, 31, 77, 171, 38, 254, 94, 127, 78, 48, 72, 178, 46, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 11, 5, 0, 3, 130, 1, 1, 0, 100, 145, 199, 34, 42, 16, 147, 64, 16, 196, 82, 35, 161, 72, 32, 211, 224, 215, 231, 68, 187, 194, 190, 68, 21, 62, 172, 49, 203, 124, 116, 100, 86, 125, 166, 211, 198, 147, 189, 132, 50, 181, 29, 55, 62, 207, 38, 81, 65, 230, 40, 76, 44, 252, 134, 196, 118, 130, 134, 190, 247, 14, 98, 49, 104, 95, 106, 254, 15, 205, 122, 96, 229, 251, 160, 105, 194, 247, 80, 121, 12, 85, 239, 16, 122, 49, 222, 119, 198, 205, 115, 47, 143, 183, 193, 48, 92, 45, 62, 209, 82, 5, 236, 130, 46, 167, 58, 37, 30, 138, 84, 64, 212, 120, 199, 16, 137, 44, 184, 41, 24, 215, 212, 163, 198, 211, 9, 201, 87, 200, 16, 29, 104, 23, 67, 176, 53, 118, 239, 117, 172, 193, 86, 199, 204, 45, 187, 73, 98, 91, 0, 129, 5, 41, 165, 75, 165, 53, 118, 154, 43, 221, 87, 171, 255, 52, 44, 125, 242, 42, 80, 187, 126, 222, 131, 94, 226, 85, 246, 123, 71, 244, 228, 210, 73, 194, 18, 104, 213, 84, 215, 147, 225, 221, 38, 113, 202, 247, 20, 253, 219, 171, 255, 87, 128, 198, 15, 17, 211, 77, 55, 45, 152, 249, 143, 47, 189, 54, 161, 14, 134, 180, 201, 89, 154, 47, 203, 125, 213, 125, 163, 103, 52, 130, 56, 220, 147, 48, 225, 165, 182, 122, 165, 199, 240, 128, 30, 30, 209, 252, 145, 1, 61, 212, 22, 78];
const TEST_LEAF_DER: &[u8] = &[48, 130, 3, 30, 48, 130, 2, 6, 160, 3, 2, 1, 2, 2, 20, 115, 247, 94, 154, 91, 236, 84, 118, 135, 241, 51, 179, 230, 34, 166, 201, 160, 185, 47, 240, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 11, 5, 0, 48, 27, 49, 25, 48, 23, 6, 3, 85, 4, 3, 12, 16, 67, 111, 110, 99, 108, 97, 118, 101, 32, 84, 101, 115, 116, 32, 67, 65, 48, 32, 23, 13, 50, 54, 49, 50, 49, 53, 49, 55, 49, 51, 52, 53, 90, 24, 15, 50, 49, 50, 54, 49, 49, 50, 49, 49, 55, 49, 51, 52, 53, 90, 48, 30, 49, 28, 48, 26, 6, 3, 85, 4, 3, 12, 19, 114, 101, 108, 97, 121, 46, 99, 111, 110, 99, 108, 97, 118, 101, 46, 116, 101, 115, 116, 48, 130, 1, 34, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0, 3, 130, 1, 15, 0, 48, 130, 1, 10, 2, 130, 1, 1, 0, 171, 2, 189, 251, 95, 15, 96, 4, 186, 144, 191, 169, 114, 28, 32, 112, 98, 217, 183, 48, 17, 124, 9, 81, 38, 123, 11, 10, 110, 55, 173, 175, 153, 69, 143, 215, 161, 152, 109, 63, 9, 154, 237, 17, 243, 60, 53, 204, 141, 115, 23, 16, 12, 114, 115, 102, 186, 208, 216, 217, 221, 83, 106, 74, 42, 189, 61, 217, 96, 122, 55, 17, 133, 145, 148, 27, 163, 21, 151, 226, 163, 82, 46, 30, 20, 218, 7, 81, 49, 178, 198, 101, 196, 121, 139, 50, 20, 154, 118, 108, 189, 84, 205, 101, 211, 248, 151, 6, 166, 252, 89, 188, 75, 172, 28, 45, 11, 37, 219, 25, 127, 1, 211, 8, 119, 200, 137, 130, 220, 247, 54, 177, 174, 50, 133, 185, 87, 198, 109, 239, 30, 68, 246, 58, 188, 181, 30, 202, 126, 59, 37, 191, 180, 216, 236, 119, 120, 138, 30, 40, 148, 27, 185, 118, 90, 231, 75, 252, 20, 171, 39, 36, 202, 206, 5, 194, 66, 102, 34, 173, 23, 242, 1, 191, 9, 51, 188, 44, 37, 107, 247, 194, 158, 26, 106, 176, 133, 178, 87, 249, 160, 206, 87, 176, 219, 149, 240, 156, 251, 227, 22, 9, 169, 166, 117, 80, 96, 236, 49, 132, 179, 96, 78, 79, 228, 177, 88, 76, 132, 126, 195, 182, 137, 118, 63, 64, 185, 164, 71, 63, 110, 55, 33, 251, 88, 208, 24, 82, 57, 27, 237, 222, 53, 207, 244, 185, 2, 3, 1, 0, 1, 163, 85, 48, 83, 48, 12, 6, 3, 85, 29, 19, 1, 1, 255, 4, 2, 48, 0, 48, 14, 6, 3, 85, 29, 15, 1, 1, 255, 4, 4, 3, 2, 5, 160, 48, 19, 6, 3, 85, 29, 37, 4, 12, 48, 10, 6, 8, 43, 6, 1, 5, 5, 7, 3, 1, 48, 30, 6, 3, 85, 29, 17, 4, 23, 48, 21, 130, 19, 114, 101, 108, 97, 121, 46, 99, 111, 110, 99, 108, 97, 118, 101, 46, 116, 101, 115, 116, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 11, 5, 0, 3, 130, 1, 1, 0, 40, 183, 122, 174, 208, 34, 46, 155, 189, 206, 222, 144, 72, 241, 153, 217, 140, 123, 129, 244, 47, 129, 116, 203, 138, 93, 243, 7, 191, 252, 3, 124, 148, 36, 15, 96, 190, 217, 154, 253, 110, 26, 251, 180, 187, 83, 239, 133, 10, 54, 213, 107, 144, 116, 2, 228, 128, 200, 178, 126, 176, 141, 158, 59, 57, 98, 55, 24, 12, 32, 113, 200, 98, 244, 145, 181, 176, 43, 199, 141, 113, 236, 75, 41, 48, 86, 210, 32, 71, 191, 116, 78, 210, 166, 119, 57, 113, 131, 132, 3, 34, 71, 41, 252, 193, 214, 124, 169, 159, 133, 57, 252, 205, 50, 49, 182, 140, 241, 1, 95, 156, 128, 79, 97, 180, 181, 189, 217, 187, 68, 225, 55, 105, 195, 245, 183, 189, 21, 74, 216, 183, 166, 164, 213, 154, 28, 94, 25, 155, 13, 161, 194, 49, 169, 65, 142, 31, 120, 217, 245, 40, 229, 153, 44, 100, 132, 46, 64, 107, 239, 143, 84, 104, 29, 55, 131, 244, 84, 88, 35, 195, 25, 20, 62, 126, 213, 30, 83, 70, 80, 110, 83, 123, 68, 148, 79, 34, 190, 178, 236, 36, 55, 211, 8, 185, 81, 148, 114, 142, 92, 72, 74, 182, 195, 53, 132, 253, 250, 40, 109, 239, 84, 103, 102, 54, 120, 223, 187, 107, 16, 218, 233, 118, 110, 170, 230, 73, 148, 129, 246, 93, 220, 119, 242, 78, 59, 4, 172, 98, 177, 194, 145, 182, 176, 57, 61];
const TEST_LEAF_KEY_DER: &[u8] = &[48, 130, 4, 191, 2, 1, 0, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0, 4, 130, 4, 169, 48, 130, 4, 165, 2, 1, 0, 2, 130, 1, 1, 0, 171, 2, 189, 251, 95, 15, 96, 4, 186, 144, 191, 169, 114, 28, 32, 112, 98, 217, 183, 48, 17, 124, 9, 81, 38, 123, 11, 10, 110, 55, 173, 175, 153, 69, 143, 215, 161, 152, 109, 63, 9, 154, 237, 17, 243, 60, 53, 204, 141, 115, 23, 16, 12, 114, 115, 102, 186, 208, 216, 217, 221, 83, 106, 74, 42, 189, 61, 217, 96, 122, 55, 17, 133, 145, 148, 27, 163, 21, 151, 226, 163, 82, 46, 30, 20, 218, 7, 81, 49, 178, 198, 101, 196, 121, 139, 50, 20, 154, 118, 108, 189, 84, 205, 101, 211, 248, 151, 6, 166, 252, 89, 188, 75, 172, 28, 45, 11, 37, 219, 25, 127, 1, 211, 8, 119, 200, 137, 130, 220, 247, 54, 177, 174, 50, 133, 185, 87, 198, 109, 239, 30, 68, 246, 58, 188, 181, 30, 202, 126, 59, 37, 191, 180, 216, 236, 119, 120, 138, 30, 40, 148, 27, 185, 118, 90, 231, 75, 252, 20, 171, 39, 36, 202, 206, 5, 194, 66, 102, 34, 173, 23, 242, 1, 191, 9, 51, 188, 44, 37, 107, 247, 194, 158, 26, 106, 176, 133, 178, 87, 249, 160, 206, 87, 176, 219, 149, 240, 156, 251, 227, 22, 9, 169, 166, 117, 80, 96, 236, 49, 132, 179, 96, 78, 79, 228, 177, 88, 76, 132, 126, 195, 182, 137, 118, 63, 64, 185, 164, 71, 63, 110, 55, 33, 251, 88, 208, 24, 82, 57, 27, 237, 222, 53, 207, 244, 185, 2, 3, 1, 0, 1, 2, 130, 1, 0, 37, 166, 233, 104, 118, 178, 30, 108, 124, 29, 81, 173, 191, 171, 148, 178, 217, 248, 224, 158, 11, 67, 121, 147, 173, 250, 202, 96, 6, 11, 105, 72, 239, 224, 194, 126, 114, 28, 106, 245, 69, 170, 160, 70, 226, 252, 159, 69, 197, 225, 16, 179, 94, 98, 54, 169, 104, 57, 130, 125, 89, 127, 59, 184, 79, 183, 177, 237, 242, 17, 134, 157, 107, 128, 181, 144, 238, 51, 219, 104, 177, 151, 239, 2, 125, 137, 209, 177, 157, 85, 36, 220, 148, 73, 68, 142, 6, 190, 73, 147, 192, 141, 242, 217, 88, 53, 244, 30, 169, 86, 135, 117, 111, 93, 218, 40, 74, 187, 143, 133, 138, 18, 191, 65, 174, 137, 239, 72, 141, 117, 100, 92, 161, 95, 128, 162, 179, 214, 46, 176, 170, 216, 32, 150, 179, 107, 151, 216, 203, 196, 90, 182, 207, 59, 147, 103, 114, 120, 27, 24, 222, 40, 141, 154, 245, 88, 249, 191, 244, 111, 226, 32, 204, 98, 159, 90, 168, 255, 135, 7, 178, 160, 73, 8, 230, 201, 46, 65, 82, 155, 41, 93, 122, 185, 236, 31, 197, 38, 72, 206, 208, 104, 74, 177, 49, 184, 168, 57, 129, 159, 219, 11, 16, 8, 214, 199, 59, 32, 34, 102, 233, 13, 116, 83, 133, 88, 65, 87, 135, 147, 216, 223, 152, 6, 91, 219, 147, 90, 133, 70, 249, 131, 86, 73, 216, 136, 128, 249, 114, 201, 89, 87, 204, 216, 67, 167, 2, 129, 129, 0, 237, 192, 193, 235, 147, 205, 143, 53, 142, 87, 107, 145, 241, 242, 228, 118, 174, 200, 131, 151, 78, 86, 155, 22, 168, 227, 68, 90, 30, 126, 28, 176, 217, 163, 82, 84, 152, 255, 89, 20, 3, 10, 226, 126, 21, 51, 43, 45, 224, 144, 52, 106, 182, 240, 236, 45, 115, 21, 195, 58, 183, 176, 215, 14, 83, 58, 172, 151, 204, 113, 236, 2, 64, 177, 189, 90, 149, 25, 188, 156, 32, 139, 121, 223, 134, 44, 122, 68, 220, 243, 57, 76, 236, 160, 136, 179, 126, 48, 241, 177, 192, 140, 36, 241, 14, 146, 241, 40, 160, 93, 80, 125, 94, 240, 247, 70, 14, 139, 146, 12, 221, 4, 205, 217, 227, 91, 26, 195, 2, 129, 129, 0, 184, 34, 171, 52, 67, 173, 36, 208, 248, 176, 162, 98, 174, 101, 66, 8, 209, 237, 38, 200, 90, 226, 237, 113, 21, 18, 101, 56, 93, 133, 245, 139, 193, 2, 106, 235, 97, 123, 135, 123, 190, 198, 196, 19, 105, 49, 166, 217, 118, 7, 236, 241, 67, 39, 146, 73, 163, 162, 116, 178, 201, 61, 214, 152, 134, 136, 3, 138, 192, 120, 176, 127, 237, 107, 156, 210, 49, 32, 139, 1, 34, 108, 252, 71, 191, 102, 24, 135, 174, 62, 111, 137, 126, 132, 107, 140, 7, 232, 129, 20, 30, 69, 132, 150, 10, 143, 18, 33, 23, 3, 114, 81, 126, 118, 134, 77, 206, 184, 16, 192, 166, 48, 230, 172, 134, 121, 34, 211, 2, 129, 129, 0, 189, 58, 90, 221, 165, 240, 200, 151, 166, 167, 251, 140, 216, 86, 42, 242, 47, 32, 150, 99, 153, 205, 34, 120, 193, 136, 201, 1, 53, 29, 200, 182, 21, 50, 129, 55, 165, 226, 46, 66, 216, 61, 20, 145, 167, 75, 231, 133, 7, 35, 159, 36, 132, 96, 114, 137, 165, 252, 95, 59, 95, 178, 87, 40, 38, 164, 31, 116, 94, 27, 25, 237, 157, 18, 26, 20, 123, 113, 85, 133, 169, 253, 120, 205, 168, 27, 196, 97, 4, 190, 109, 15, 197, 145, 235, 219, 120, 135, 122, 6, 176, 170, 154, 72, 102, 2, 28, 0, 234, 201, 250, 99, 30, 106, 137, 84, 112, 5, 52, 4, 26, 241, 84, 233, 163, 164, 2, 67, 2, 129, 129, 0, 147, 156, 47, 52, 201, 159, 238, 104, 155, 68, 54, 24, 247, 134, 242, 229, 209, 43, 212, 176, 62, 179, 181, 246, 182, 22, 182, 15, 246, 97, 34, 19, 115, 153, 117, 142, 213, 233, 202, 21, 120, 61, 45, 8, 6, 135, 40, 35, 33, 204, 126, 180, 117, 202, 46, 42, 92, 68, 42, 90, 252, 154, 87, 2, 148, 174, 74, 112, 155, 148, 228, 160, 216, 250, 48, 144, 11, 147, 243, 250, 231, 215, 8, 114, 151, 203, 199, 148, 85, 41, 118, 14, 121, 222, 187, 188, 88, 198, 153, 91, 64, 93, 40, 73, 131, 147, 103, 204, 32, 255, 193, 79, 245, 26, 28, 214, 25, 6, 83, 95, 172, 154, 125, 1, 7, 23, 234, 195, 2, 129, 129, 0, 186, 72, 160, 96, 6, 218, 207, 31, 19, 68, 216, 216, 115, 234, 199, 167, 96, 183, 146, 23, 31, 16, 0, 66, 87, 147, 255, 75, 66, 54, 174, 64, 69, 137, 185, 91, 241, 48, 217, 254, 133, 63, 96, 117, 231, 233, 242, 250, 88, 24, 35, 134, 97, 221, 235, 82, 88, 238, 197, 247, 5, 12, 49, 173, 186, 134, 158, 11, 1, 65, 251, 9, 145, 31, 235, 123, 151, 189, 202, 148, 107, 35, 220, 242, 216, 188, 163, 130, 149, 166, 46, 175, 215, 159, 251, 212, 143, 12, 182, 224, 196, 68, 40, 106, 96, 194, 225, 185, 51, 157, 131, 48, 194, 98, 229, 57, 129, 50, 225, 101, 18, 121, 236, 153, 223, 29, 37, 200];

#[derive(Debug, Clone)]
struct SocksRequestRecord {
    methods: Vec<u8>,
    username: Option<String>,
    password: Option<String>,
    atyp: u8,
    target_host: String,
    target_port: u16,
}

#[derive(Clone)]
enum ProxyBehavior {
    Forward {
        target: SocketAddr,
        accept_password: Option<String>,
    },
    RejectAuth,
    DropAfterGreeting,
    ForceUnauthenticatedMethod,
    AllowThenDrop {
        allow_count: Arc<AtomicUsize>,
        target: SocketAddr,
    },
}

struct FakeSocks5Proxy {
    addr: SocketAddr,
    records: Arc<Mutex<Vec<SocksRequestRecord>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl FakeSocks5Proxy {
    async fn start(behavior: ProxyBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let records = Arc::new(Mutex::new(Vec::new()));
        let records_bg = Arc::clone(&records);

        let task = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let behavior = behavior.clone();
                let records = Arc::clone(&records_bg);
                tokio::spawn(async move {
                    let _ = handle_socks5_client(&mut client, behavior, records).await;
                });
            }
        });

        Self {
            addr,
            records,
            _task: task,
        }
    }

    fn url(&self) -> Url {
        Url::parse(&format!("socks5h://{}", self.addr)).unwrap()
    }

    fn records(&self) -> Vec<SocksRequestRecord> {
        self.records.lock().unwrap().clone()
    }
}

async fn handle_socks5_client(
    client: &mut TcpStream,
    behavior: ProxyBehavior,
    records: Arc<Mutex<Vec<SocksRequestRecord>>>,
) -> std::io::Result<()> {
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Ok(());
    }
    let nmethods = usize::from(header[1]);
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;

    if matches!(behavior, ProxyBehavior::DropAfterGreeting) {
        records.lock().unwrap().push(SocksRequestRecord {
            methods,
            username: None,
            password: None,
            atyp: 0,
            target_host: String::new(),
            target_port: 0,
        });
        return Ok(());
    }

    if matches!(behavior, ProxyBehavior::ForceUnauthenticatedMethod) {
        records.lock().unwrap().push(SocksRequestRecord {
            methods,
            username: None,
            password: None,
            atyp: 0,
            target_host: String::new(),
            target_port: 0,
        });
        client.write_all(&[0x05, 0x00]).await?;
        let _ = client.flush().await;
        return Ok(());
    }

    if methods != [0x02] {
        client.write_all(&[0x05, 0xFF]).await?;
        return Ok(());
    }

    // Select username/password auth (0x02) so credentials are always transmitted.
    client.write_all(&[0x05, 0x02]).await?;

    let mut auth_hdr = [0u8; 2];
    client.read_exact(&mut auth_hdr).await?;
    let ulen = usize::from(auth_hdr[1]);
    let mut ubuf = vec![0u8; ulen];
    client.read_exact(&mut ubuf).await?;
    let mut plen_buf = [0u8; 1];
    client.read_exact(&mut plen_buf).await?;
    let plen = usize::from(plen_buf[0]);
    let mut pbuf = vec![0u8; plen];
    client.read_exact(&mut pbuf).await?;

    let username = String::from_utf8_lossy(&ubuf).to_string();
    let password = String::from_utf8_lossy(&pbuf).to_string();

    match &behavior {
        ProxyBehavior::RejectAuth => {
            records.lock().unwrap().push(SocksRequestRecord {
                methods,
                username: Some(username),
                password: Some(password),
                atyp: 0,
                target_host: String::new(),
                target_port: 0,
            });
            client.write_all(&[0x01, 0x01]).await?;
            return Ok(());
        }
        ProxyBehavior::Forward {
            accept_password: Some(expected),
            ..
        } if expected != &password => {
            records.lock().unwrap().push(SocksRequestRecord {
                methods,
                username: Some(username),
                password: Some(password),
                atyp: 0,
                target_host: String::new(),
                target_port: 0,
            });
            client.write_all(&[0x01, 0x01]).await?;
            return Ok(());
        }
        _ => {}
    }

    client.write_all(&[0x01, 0x00]).await?;

    let mut req_hdr = [0u8; 4];
    client.read_exact(&mut req_hdr).await?;
    let atyp = req_hdr[3];
    let target_host = match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; usize::from(len[0])];
            client.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        _ => return Ok(()),
    };
    let mut port_buf = [0u8; 2];
    client.read_exact(&mut port_buf).await?;
    let target_port = u16::from_be_bytes(port_buf);

    records.lock().unwrap().push(SocksRequestRecord {
        methods,
        username: Some(username),
        password: Some(password),
        atyp,
        target_host,
        target_port,
    });

    let forward_to = match behavior {
        ProxyBehavior::Forward { target, .. } => target,
        ProxyBehavior::AllowThenDrop {
            allow_count,
            target,
        } => {
            let remaining = allow_count.load(Ordering::SeqCst);
            if remaining == 0 {
                return Ok(());
            }
            allow_count.fetch_sub(1, Ordering::SeqCst);
            target
        }
        ProxyBehavior::RejectAuth
        | ProxyBehavior::DropAfterGreeting
        | ProxyBehavior::ForceUnauthenticatedMethod => return Ok(()),
    };

    let mut upstream = TcpStream::connect(forward_to).await?;
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await?;
    let _ = tokio::io::copy_bidirectional(client, &mut upstream).await;
    Ok(())
}

fn test_tls_acceptor() -> TlsAcceptor {
    let cert = CertificateDer::from(TEST_LEAF_DER);
    let ca = CertificateDer::from(TEST_CA_DER);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_LEAF_KEY_DER));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert, ca], key)
        .unwrap();
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(server_config))
}

fn test_root_store() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(TEST_CA_DER)).unwrap();
    roots
}

#[derive(Clone)]
enum ServerMode {
    WsAndNip11 { nip11_body: Option<String>, http_status: u16 },
    Redirect { location: String },
    DropImmediately,
}

async fn start_relay_backend(
    tls: Option<TlsAcceptor>,
    mode: ServerMode,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_count = Arc::new(AtomicUsize::new(0));
    let count_bg = Arc::clone(&accept_count);

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count_bg.fetch_add(1, Ordering::SeqCst);
            let tls = tls.clone();
            let mode = mode.clone();
            tokio::spawn(async move {
                if let Some(acceptor) = tls {
                    if let Ok(tls_stream) = acceptor.accept(stream).await {
                        serve_http_or_ws(tls_stream, mode).await;
                    }
                } else {
                    serve_http_or_ws(stream, mode).await;
                }
            });
        }
    });

    (addr, accept_count, handle)
}

async fn serve_http_or_ws<S>(mut stream: S, mode: ServerMode)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if matches!(mode, ServerMode::DropImmediately) {
        return;
    }

    let mut peek = vec![0u8; 4096];
    let n = match stream.read(&mut peek).await {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req_text = String::from_utf8_lossy(&peek[..n]);
    let is_ws = req_text
        .to_ascii_lowercase()
        .contains("upgrade: websocket");

    match mode {
        ServerMode::Redirect { location } => {
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
        }
        ServerMode::WsAndNip11 {
            nip11_body,
            http_status,
        } => {
            if is_ws {
                // Replay the already-read HTTP upgrade bytes into tokio-tungstenite via a duplex bridge.
                let (mut client_side, server_side) = tokio::io::duplex(8192);
                let replay = peek[..n].to_vec();
                tokio::spawn(async move {
                    let _ = client_side.write_all(&replay).await;
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut client_side).await;
                });
                if let Ok(mut ws) = tokio_tungstenite::accept_async(server_side).await {
                    while let Some(Ok(msg)) = ws.next().await {
                        if let Message::Text(txt) = msg {
                            let _ = ws.send(Message::Text(format!("echo:{txt}").into())).await;
                        } else if matches!(msg, Message::Close(_)) {
                            let _ = ws.close(None).await;
                            break;
                        }
                    }
                }
            } else {
                let req_lower = req_text.to_ascii_lowercase();
                assert!(
                    req_lower.contains("accept: application/nostr+json"),
                    "NIP-11 request must send Accept: application/nostr+json, got: {req_text}"
                );
                let body = nip11_body.unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 {http_status} OK\r\nContent-Type: application/nostr+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            }
        }
        ServerMode::DropImmediately => {}
    }
}

#[tokio::test]
async fn routing_remote_dns() {
    let default_policy = RoutePolicy::default();
    assert_eq!(default_policy.mode, TorMode::Required);
    assert_eq!(
        default_policy.socks5_proxy,
        Url::parse(DEFAULT_TOR_PROXY_URL).unwrap()
    );
    let tor_browser_policy = RoutePolicy::tor_browser("vault-tb").unwrap();
    assert_eq!(
        tor_browser_policy.socks5_proxy,
        Url::parse(TOR_BROWSER_PROXY_URL).unwrap()
    );

    let (tls_addr, _tls_hits, _tls_task) = start_relay_backend(
        Some(test_tls_acceptor()),
        ServerMode::WsAndNip11 {
            nip11_body: Some(r#"{"limitation":{"max_message_length":131072}}"#.to_string()),
            http_status: 200,
        },
    )
    .await;

    let (onion_addr, _onion_hits, _onion_task) = start_relay_backend(
        None,
        ServerMode::WsAndNip11 {
            nip11_body: Some(r#"{"name":"onion-no-limits"}"#.to_string()),
            http_status: 200,
        },
    )
    .await;

    let proxy_tls = FakeSocks5Proxy::start(ProxyBehavior::Forward {
        target: tls_addr,
        accept_password: None,
    })
    .await;
    let proxy_onion = FakeSocks5Proxy::start(ProxyBehavior::Forward {
        target: onion_addr,
        accept_password: None,
    })
    .await;

    // Vault A queries TLS clearnet relay using a non-existent domain name (`relay.conclave.test`)
    // that only the SOCKS5 proxy + SAN certificate resolve.
    let policy_a = RoutePolicy::required_with_proxy(proxy_tls.url(), "vault-alpha").unwrap();
    let dialer_a = TorDialer::with_root_certs(policy_a, test_root_store()).unwrap();

    let wss_relay = Url::parse(&format!("wss://relay.conclave.test:{}/nostr", tls_addr.port())).unwrap();
    assert_eq!(
        nip11_url(&wss_relay).unwrap().as_str(),
        format!("https://relay.conclave.test:{}/nostr", tls_addr.port())
    );

    let limits_a = dialer_a.limits(&wss_relay).await.unwrap();
    assert_eq!(limits_a.max_message_length, 131_072);
    assert!(limits_a.from_nip11);
    assert_eq!(dialer_a.status(), TransportStatus::Online);

    let mut sock_a = dialer_a.connect(&wss_relay).await.unwrap();
    sock_a.send_text("hello-alpha").await.unwrap();
    let echoed_a = sock_a.recv_text().await.unwrap().unwrap();
    assert_eq!(echoed_a, "echo:hello-alpha");
    sock_a.close().await.unwrap();

    // Vault B uses a distinct vault tag over the same proxy -> distinct SOCKS5 credentials.
    let policy_b = RoutePolicy::required_with_proxy(proxy_tls.url(), "vault-beta").unwrap();
    let dialer_b = TorDialer::with_root_certs(policy_b, test_root_store()).unwrap();
    let limits_b = dialer_b.limits(&wss_relay).await.unwrap();
    assert_eq!(limits_b.max_message_length, 131_072);

    let records_tls = proxy_tls.records();
    assert_eq!(records_tls.len(), 3);
    for rec in &records_tls {
        assert_eq!(rec.methods, vec![0x02]);
        assert_eq!(rec.username.as_deref(), Some(SOCKS5_AUTH_USERNAME));
        assert_eq!(rec.atyp, 0x03, "domain must be forwarded as SOCKS5 ATYP=0x03");
        assert_eq!(rec.target_host, "relay.conclave.test");
        assert_eq!(rec.target_port, tls_addr.port());
    }
    assert_eq!(records_tls[0].password.as_deref(), Some("vault-alpha"));
    assert_eq!(records_tls[1].password.as_deref(), Some("vault-alpha"));
    assert_eq!(records_tls[2].password.as_deref(), Some("vault-beta"));

    // Onion relay omitting `limitation.max_message_length` defaults to 48 KiB (49_152 bytes).
    let policy_onion = RoutePolicy::required_with_proxy(proxy_onion.url(), "vault-onion").unwrap();
    let dialer_onion = TorDialer::new(policy_onion).unwrap();
    let onion_relay = Url::parse("ws://conclavexmr1234567.onion:7448/").unwrap();
    let onion_limits = dialer_onion.limits(&onion_relay).await.unwrap();
    assert_eq!(onion_limits.max_message_length, DEFAULT_RELAY_MAX_MESSAGE_BYTES);
    assert_eq!(onion_limits.max_message_length, 49_152);
    assert!(!onion_limits.from_nip11);

    let mut onion_sock = dialer_onion.connect(&onion_relay).await.unwrap();
    onion_sock.send_text("hello-onion").await.unwrap();
    let echoed_onion = onion_sock.recv_text().await.unwrap().unwrap();
    assert_eq!(echoed_onion, "echo:hello-onion");
    onion_sock.close().await.unwrap();

    let records_onion = proxy_onion.records();
    assert_eq!(records_onion.len(), 2);
    for rec in &records_onion {
        assert_eq!(rec.methods, vec![0x02]);
        assert_eq!(rec.username.as_deref(), Some(SOCKS5_AUTH_USERNAME));
        assert_eq!(rec.password.as_deref(), Some("vault-onion"));
        assert_eq!(rec.atyp, 0x03);
        assert_eq!(rec.target_host, "conclavexmr1234567.onion");
        assert_eq!(rec.target_port, 7448);
    }
}

#[tokio::test]
async fn routing_fail_closed() {
    // 1. Direct canary listener that MUST receive zero connections in Required mode and for .onion.
    let (canary_addr, canary_hits, _canary_task) = start_relay_backend(
        None,
        ServerMode::WsAndNip11 {
            nip11_body: Some(r#"{"limitation":{"max_message_length":65536}}"#.to_string()),
            http_status: 200,
        },
    )
    .await;

    // Bind and immediately drop a listener to obtain a guaranteed closed SOCKS5 port.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_proxy_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let closed_proxy_url = Url::parse(&format!("socks5h://{closed_proxy_addr}")).unwrap();

    // Unreachable proxy + DNS-sensitive hostname -> fail closed, OfflineTorUnreachable.
    let dialer_closed =
        TorDialer::new(RoutePolicy::required_with_proxy(closed_proxy_url.clone(), "vault-closed").unwrap())
            .unwrap();
    let dns_canary_url = Url::parse("wss://dns-canary-never-resolve.invalid:443/").unwrap();
    assert!(matches!(
        dialer_closed.connect(&dns_canary_url).await,
        Err(TransportError::TorUnreachable(_))
    ));
    assert_eq!(dialer_closed.status(), TransportStatus::OfflineTorUnreachable);
    assert!(matches!(
        dialer_closed.limits(&dns_canary_url).await,
        Err(TransportError::TorUnreachable(_))
    ));
    assert_eq!(dialer_closed.status(), TransportStatus::OfflineTorUnreachable);

    // Unreachable proxy + loopback clearnet target -> ZERO direct TCP attempts in Required mode.
    let direct_target_url = Url::parse(&format!("ws://{}/", canary_addr)).unwrap();
    assert!(matches!(
        dialer_closed.connect(&direct_target_url).await,
        Err(TransportError::TorUnreachable(_))
    ));
    assert!(matches!(
        dialer_closed.limits(&direct_target_url).await,
        Err(TransportError::TorUnreachable(_))
    ));
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);

    // 2. Failed SOCKS5 authentication -> OfflineTorUnreachable, zero direct attempts.
    let reject_auth_proxy = FakeSocks5Proxy::start(ProxyBehavior::RejectAuth).await;
    let dialer_bad_auth =
        TorDialer::new(RoutePolicy::required_with_proxy(reject_auth_proxy.url(), "bad-vault").unwrap())
            .unwrap();
    assert!(matches!(
        dialer_bad_auth.connect(&direct_target_url).await,
        Err(TransportError::TorUnreachable(_))
    ));
    assert_eq!(dialer_bad_auth.status(), TransportStatus::OfflineTorUnreachable);
    assert!(matches!(
        dialer_bad_auth.limits(&direct_target_url).await,
        Err(TransportError::TorUnreachable(_))
    ));
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);

    // 2b. Proxy dropping connection mid-SOCKS5 greeting -> OfflineTorUnreachable, zero direct attempts.
    let drop_greeting_proxy = FakeSocks5Proxy::start(ProxyBehavior::DropAfterGreeting).await;
    let dialer_drop_greeting = TorDialer::new(
        RoutePolicy::required_with_proxy(drop_greeting_proxy.url(), "vault-drop-greet").unwrap(),
    )
    .unwrap();
    assert!(matches!(
        dialer_drop_greeting.connect(&direct_target_url).await,
        Err(TransportError::TorUnreachable(_))
    ));
    assert_eq!(
        dialer_drop_greeting.status(),
        TransportStatus::OfflineTorUnreachable
    );
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);

    // 2c. Proxy selecting unauthenticated method 0x00 must be rejected (OfflineTorUnreachable).
    let unauth_proxy = FakeSocks5Proxy::start(ProxyBehavior::ForceUnauthenticatedMethod).await;
    let dialer_unauth = TorDialer::new(
        RoutePolicy::required_with_proxy(unauth_proxy.url(), "vault-unauth").unwrap(),
    )
    .unwrap();
    assert!(matches!(
        dialer_unauth.connect(&direct_target_url).await,
        Err(TransportError::TorUnreachable(_))
    ));
    assert_eq!(dialer_unauth.status(), TransportStatus::OfflineTorUnreachable);
    assert!(matches!(
        dialer_unauth.limits(&direct_target_url).await,
        Err(TransportError::TorUnreachable(_))
    ));
    assert_eq!(dialer_unauth.status(), TransportStatus::OfflineTorUnreachable);
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);

    // 3. Dropped reconnect -> first connect succeeds, reconnect drops on proxy, fails closed.
    let (ws_backend_addr, _ws_hits, _ws_task) = start_relay_backend(
        None,
        ServerMode::WsAndNip11 {
            nip11_body: Some("{}".to_string()),
            http_status: 200,
        },
    )
    .await;
    let drop_reconnect_proxy = FakeSocks5Proxy::start(ProxyBehavior::AllowThenDrop {
        allow_count: Arc::new(AtomicUsize::new(1)),
        target: ws_backend_addr,
    })
    .await;
    let dialer_reconnect = TorDialer::new(
        RoutePolicy::required_with_proxy(drop_reconnect_proxy.url(), "vault-reconn").unwrap(),
    )
    .unwrap();
    let onion_url = Url::parse("ws://droppedreconn1234.onion:7448/").unwrap();
    let sock1 = dialer_reconnect.connect(&onion_url).await.unwrap();
    assert_eq!(dialer_reconnect.status(), TransportStatus::Online);
    drop(sock1);
    assert!(matches!(
        dialer_reconnect.connect(&onion_url).await,
        Err(TransportError::TorUnreachable(_))
    ));
    assert_eq!(
        dialer_reconnect.status(),
        TransportStatus::OfflineTorUnreachable
    );

    // 4. TLS server name mismatch must fail validation for wss:// and https://.
    let (tls_addr, _tls_hits, _tls_task) = start_relay_backend(
        Some(test_tls_acceptor()),
        ServerMode::WsAndNip11 {
            nip11_body: Some(r#"{"limitation":{"max_message_length":65536}}"#.to_string()),
            http_status: 200,
        },
    )
    .await;
    let tls_proxy = FakeSocks5Proxy::start(ProxyBehavior::Forward {
        target: tls_addr,
        accept_password: None,
    })
    .await;
    let dialer_tls = TorDialer::with_root_certs(
        RoutePolicy::required_with_proxy(tls_proxy.url(), "vault-tls").unwrap(),
        test_root_store(),
    )
    .unwrap();
    let wrong_host_url =
        Url::parse(&format!("wss://wrong-host.conclave.test:{}/", tls_addr.port())).unwrap();
    assert!(dialer_tls.connect(&wrong_host_url).await.is_err());
    assert!(dialer_tls.limits(&wrong_host_url).await.is_err());

    // 5. HTTP redirect must NEVER be followed (neither on WebSocket nor on NIP-11 discovery).
    let (redirect_addr, _redir_hits, _redir_task) = start_relay_backend(
        None,
        ServerMode::Redirect {
            location: format!("http://{}/should-never-hit", canary_addr),
        },
    )
    .await;
    let redir_proxy = FakeSocks5Proxy::start(ProxyBehavior::Forward {
        target: redirect_addr,
        accept_password: None,
    })
    .await;
    let dialer_redir =
        TorDialer::new(RoutePolicy::required_with_proxy(redir_proxy.url(), "vault-redir").unwrap())
            .unwrap();
    let redir_relay = Url::parse("ws://redirect-relay.invalid:7448/").unwrap();
    assert!(dialer_redir.connect(&redir_relay).await.is_err());
    assert!(dialer_redir.limits(&redir_relay).await.is_err());
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);

    // 6. Failed NIP-11 lookups over Tor never bypass Tor; absent/404 falls back to 48 KiB.
    let (not_found_addr, _nf_hits, _nf_task) = start_relay_backend(
        None,
        ServerMode::WsAndNip11 {
            nip11_body: None,
            http_status: 404,
        },
    )
    .await;
    let nf_proxy = FakeSocks5Proxy::start(ProxyBehavior::Forward {
        target: not_found_addr,
        accept_password: None,
    })
    .await;
    let dialer_nf =
        TorDialer::new(RoutePolicy::required_with_proxy(nf_proxy.url(), "vault-nf").unwrap())
            .unwrap();
    let nf_limits = dialer_nf
        .limits(&Url::parse("ws://no-nip11.invalid:7448/").unwrap())
        .await
        .unwrap();
    assert_eq!(nf_limits.max_message_length, DEFAULT_RELAY_MAX_MESSAGE_BYTES);
    assert!(!nf_limits.from_nip11);

    let (drop_addr, _drop_hits, _drop_task) =
        start_relay_backend(None, ServerMode::DropImmediately).await;
    let drop_proxy = FakeSocks5Proxy::start(ProxyBehavior::Forward {
        target: drop_addr,
        accept_password: None,
    })
    .await;
    let dialer_drop_nip11 =
        TorDialer::new(RoutePolicy::required_with_proxy(drop_proxy.url(), "vault-drop").unwrap())
            .unwrap();
    assert!(dialer_drop_nip11
        .limits(&Url::parse("ws://drops-nip11.invalid:7448/").unwrap())
        .await
        .is_err());
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);

    // 7. Preferred mode: falls back to direct ONLY for non-.onion clearnet, NEVER for .onion.
    let dialer_preferred = TorDialer::new(
        RoutePolicy::preferred(closed_proxy_url, "vault-pref").unwrap(),
    )
    .unwrap();
    assert!(matches!(
        dialer_preferred.connect(&onion_url).await,
        Err(TransportError::TorUnreachable(_))
    ));
    assert!(matches!(
        dialer_preferred.limits(&onion_url).await,
        Err(TransportError::TorUnreachable(_))
    ));
    // Clearnet fallback in Preferred mode hits the local canary directly.
    let pref_limits = dialer_preferred.limits(&direct_target_url).await.unwrap();
    assert_eq!(pref_limits.max_message_length, 65_536);
    let mut pref_sock = dialer_preferred.connect(&direct_target_url).await.unwrap();
    pref_sock.send_text("pref-direct").await.unwrap();
    assert_eq!(pref_sock.recv_text().await.unwrap().unwrap(), "echo:pref-direct");
    pref_sock.close().await.unwrap();

    // 8. Disabled mode: isolated local tests work directly for clearnet, still reject .onion.
    let dialer_disabled = TorDialer::new(RoutePolicy::disabled()).unwrap();
    assert!(dialer_disabled.connect(&onion_url).await.is_err());
    let mut dis_sock = dialer_disabled.connect(&direct_target_url).await.unwrap();
    dis_sock.send_text("disabled-local").await.unwrap();
    assert_eq!(dis_sock.recv_text().await.unwrap().unwrap(), "echo:disabled-local");
    dis_sock.close().await.unwrap();
}
