package io.github.prajwaljadhav01.purgeline.flink;

import io.github.prajwaljadhav01.purgeline.FieldCipher;
import org.apache.flink.table.functions.FunctionContext;
import org.apache.flink.table.functions.ScalarFunction;

/**
 * {@code PL_ENCRYPT(value, principal_id, purpose_id, column_name)}: the value encrypted with the
 * person's consent key, or NULL if they have no active consent for that purpose (so plaintext
 * never reaches the sink).
 *
 * <pre>
 * CREATE FUNCTION PL_ENCRYPT AS 'io.github.prajwaljadhav01.purgeline.flink.PlEncrypt';
 * INSERT INTO pinot_visits
 * SELECT PL_TOKEN(patient_id, patient_id, 'care', 'patient_id') AS patient_token,
 *        PL_ENCRYPT(diagnosis, patient_id, 'care', 'diagnosis') AS diagnosis,
 *        visit_time, department
 * FROM visits;
 * </pre>
 */
public class PlEncrypt extends ScalarFunction {

    private transient FieldCipher cipher;

    @Override
    public void open(FunctionContext context) {
        cipher = PurgelineUdfSupport.cipher(context);
    }

    public String eval(String value, String principalId, String purposeId, String column) {
        if (value == null || principalId == null || purposeId == null || column == null) {
            return null;
        }
        return cipher.encrypt(principalId, purposeId, column, value).orElse(null);
    }
}
