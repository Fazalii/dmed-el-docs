if (window.location.protocol === 'file:') {
  window.location.replace('http://127.0.0.1:8765/');
}

const form = document.querySelector('.pin-form');
const fields = [...form.querySelectorAll('input')];
const button = form.querySelector('button');
const status = form.querySelector('.status');
const error = new URLSearchParams(window.location.search).get('pin');

if (error === 'wrong') {
  status.textContent = 'Неверный PIN-код.';
  fields[0].focus();
} else if (error === 'wait') {
  status.textContent = 'Слишком много попыток. Повторите через минуту.';
}

function refreshForm() {
  button.disabled = fields.some((field) => !field.value);
  status.textContent = '';
}

function fillFrom(start, value) {
  const digits = value.replace(/[^0-9]/g, '').slice(0, fields.length - start);

  for (const [offset, digit] of [...digits].entries()) {
    fields[start + offset].value = digit;
  }

  if (digits) {
    fields[Math.min(start + digits.length, fields.length - 1)].focus();
  }

  refreshForm();
}

fields.forEach((field, index) => {
  field.addEventListener('focus', () => field.select());

  field.addEventListener('input', () => {
    const entered = field.value;
    field.value = '';
    fillFrom(entered.replace(/[^0-9]/g, '').length === fields.length ? 0 : index, entered);
  });

  field.addEventListener('paste', (event) => {
    event.preventDefault();
    const pasted = event.clipboardData.getData('text').replace(/[^0-9]/g, '');
    fillFrom(pasted.length === fields.length ? 0 : index, pasted);
  });

  field.addEventListener('keydown', (event) => {
    if (event.key === 'Backspace' && !field.value && index > 0) {
      event.preventDefault();
      const previous = fields[index - 1];
      previous.value = '';
      previous.focus();
      refreshForm();
    }

    if (event.key === 'ArrowLeft' && index > 0) {
      event.preventDefault();
      fields[index - 1].focus();
    }

    if (event.key === 'ArrowRight' && index < fields.length - 1) {
      event.preventDefault();
      fields[index + 1].focus();
    }
  });
});
