import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { assessmentKeys } from "../src/content/assessment-keys.js";

const curriculum = JSON.parse(await readFile(new URL("../public/curriculum-lessons.json", import.meta.url), "utf8"));

test("every curriculum module has a private answer key for each checkpoint question", () => {
  assert.equal(curriculum.modules.length, 32);
  const ids = new Set();
  for (const module of curriculum.modules) {
    assert.ok(!ids.has(module.id), `duplicate module id: ${module.id}`);
    ids.add(module.id);
    assert.ok(module.curricula.length > 0, `${module.id} has no curriculum pathway`);
    assert.equal(module.assessment.questions.length, 5, `${module.id} must have five checkpoint questions`);
    const key = assessmentKeys[module.id];
    assert.ok(key, `missing private answer key: ${module.id}`);
    assert.equal(key.grade, module.grade);
    assert.equal(key.subject, module.subject);
    assert.equal(key.topicSlug, module.topicSlug);
    const questionIds = new Set(module.assessment.questions.map(question => question.id));
    assert.equal(questionIds.size, module.assessment.questions.length, `duplicate question id in ${module.id}`);
    assert.deepEqual(Object.keys(key.answers).sort(), [...questionIds].sort());
    for (const question of module.assessment.questions) {
      const answerIndex = key.answers[question.id];
      assert.ok(Number.isInteger(answerIndex) && answerIndex >= 0 && answerIndex < question.options.length,
        `invalid answer index for ${module.id}/${question.id}`);
    }
  }
  assert.equal(Object.keys(assessmentKeys).length, curriculum.modules.length);
});

test("Grade 10 Term 2 includes the supplied subject coverage without misplacing IEB Life Sciences topics", () => {
  const termTwo = curriculum.modules.filter(module => module.grade === 10 && module.term === 2);
  assert.equal(termTwo.length, 12);
  const termThree = curriculum.modules.filter(module => module.grade === 10 && module.term === 3);
  assert.equal(termThree.length, 12);
  assert.ok(termThree.some(module => module.subject === "MATHEMATICS" && module.topicSlug === "analytical-geometry"));
  assert.ok(termThree.some(module => module.subject === "MATHEMATICS" && module.topicSlug === "finance-growth-decay"));
  assert.ok(termThree.some(module => module.subject === "PHYSICAL_SCIENCES" && module.topicSlug === "chemical-bonding"));
  assert.ok(termThree.some(module => module.subject === "LIFE_SCIENCES" && module.topicSlug === "biosphere-ecosystems"));
  assert.equal(termThree.find(module => module.topicSlug === "history-life-earth").curricula.includes("IEB"), false);
  assert.equal(termThree.find(module => module.topicSlug === "mammalian-circulatory-system").curricula.includes("CAPS"), false);
  assert.ok(termTwo.some(module => module.subject === "MATHEMATICS" && module.topicSlug === "functions"));
  assert.ok(termTwo.some(module => module.subject === "MATHEMATICS" && module.topicSlug === "trigonometric-functions"));
  assert.ok(termTwo.some(module => module.subject === "MATHEMATICS" && module.topicSlug === "euclidean-geometry"));
  assert.ok(termTwo.some(module => module.subject === "PHYSICAL_SCIENCES" && module.topicSlug === "electric-circuits"));
  assert.ok(termTwo.some(module => module.subject === "PHYSICAL_SCIENCES" && module.topicSlug === "atomic-structure"));
  assert.ok(termTwo.some(module => module.subject === "LIFE_SCIENCES" && module.topicSlug === "plant-support-transport"));
  assert.equal(termTwo.find(module => module.topicSlug === "animal-tissues").curricula.includes("IEB"), false);
  assert.equal(termTwo.find(module => module.topicSlug === "transport-systems-animals").curricula.includes("IEB"), false);
});
