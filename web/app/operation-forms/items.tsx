import { useTranslation } from 'react-i18next';
import { ItemSave } from '../../../shared/operations';
import type { OperationCall } from '../../../shared/operations';
import { formText } from '../api';
import { InputField, TextareaField } from '../form-fields';
import { defineForm } from './types';
import { loadOwner, OwnerFields } from './common';
import type { OwnedForm } from './common';

// The values the operation names, each entered under its name: a hidden one is sealed in this browser.
const named = (data: OwnedForm) => ItemSave.shape.values.parse(data.invocation.input.values);
export const itemForm = defineForm({
  load: (invocation: OperationCall) => loadOwner(invocation),
  submit: (data: OwnedForm, form: FormData) => ({ input: { ...data.invocation.input,
    name: data.invocation.input.name ?? formText(form, 'name') },
    // A value is saved as it was entered, with the spaces it has.
    material: { values: named(data).map(({ name }, index) => ({ name, value: String(form.get('value:' + index) ?? '') })) } }),
  Fields: ({ data }: { data: OwnedForm }) => {
    const { t } = useTranslation();
    return <><OwnerFields data={data} name />{named(data).map(({ name, hidden }, index) => hidden
      ? <TextareaField key={name} name={'value:' + index} label={name} hint={t('hiddenValue')} autoComplete="off" rows={3} spellCheck={false} required />
      : <InputField key={name} name={'value:' + index} label={name} autoComplete="off" maxLength={2000} required />)}</>;
  },
});
