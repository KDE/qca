// Internal provider adapter; not part of QCA's installed API.
#ifndef QCA_PORTABLE_ARGON2ID_H
#define QCA_PORTABLE_ARGON2ID_H

#include "qcaprovider.h"

namespace QcaPortable {
QCA::Argon2idContext *createArgon2idContext(QCA::Provider *provider);
}

#endif
